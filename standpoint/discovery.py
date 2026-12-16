"""Advisory installed application inventories for one transport."""

from hmac import compare_digest, digest as mac
import json
import os
from pathlib import Path
import pwd
import re
from secrets import token_bytes
import stat

from standpoint.program import LaunchUnavailable, resolve_program
from standpoint.session import digest, json_bytes


class InvalidCursor(ValueError):
    """A continuation cannot be used with the current query or inventory."""


def _program_match_rank(name, query):
    folded = name.casefold()
    if not query or folded == query:
        return 0
    if folded.startswith(query):
        return 1
    if any(token.startswith(query) for token in re.split(r"[-_.\s]+", folded)):
        return 2
    return None


class ProgramInventory:
    def __init__(self):
        self._cursor_key = token_bytes(32)
        self._witnesses = {}

    def witness(self, image):
        self._witnesses[image["path"]] = image

    def _cursor(self, query, name):
        return mac(self._cursor_key, json_bytes([query, name]), "sha256").hex()

    def list(self, *, query="", cursor=None, limit=25):
        from standpoint._native import HostError, installed_program_names

        query = query.casefold()
        ranked = sorted((rank, name) for name in installed_program_names()
                        if (rank := _program_match_rank(name, query)) is not None)
        names = [name for _, name in ranked]
        if cursor is not None:
            for index, name in enumerate(names):
                if cursor == self._cursor(query, name):
                    names = names[index + 1:]
                    break
            else:
                raise InvalidCursor("invalid cursor")
        candidates = []
        for name in names[:limit]:
            capabilities = []
            limitations = ["native_input_executor_required"]
            try:
                image = resolve_program([name])
            except HostError as error:
                executable = None
                resolution = {"status": "unsupported", "reason": error.code}
                detail = getattr(error, "detail", error.code)
                if error.code == "unsupported_launch_policy" and detail != error.code:
                    resolution["error_detail"] = detail
                status = "unsupported"
                limitations.append(error.code)
            else:
                executable = image["path"]
                resolution = {"status": "resolved", "image": image}
                if "launcher" in image:
                    resolution["launch_policy"] = "audited_launcher"
                if self._witnesses.get(executable) == image:
                    status = "previously_witnessed"
                    capabilities.append("observe")
                else:
                    status = "unverified"
                    limitations.append("window_unverified")
            candidates.append({
                "candidate_id": digest(name.encode()), "name": name, "executable": executable,
                "resolution": resolution, "graphical_status": status,
                "capabilities": capabilities, "limitations": limitations,
            })
        next_cursor = self._cursor(query, names[limit - 1]) if len(names) > limit else None
        return {"candidates": candidates, "next_cursor": next_cursor}


_CHROME_NAMES = {"google-chrome", "google-chrome-stable"}
_BROWSER_NAMES = _CHROME_NAMES | {"brave-browser", "chromium", "chromium-browser", "firefox", "opera"}
_BROWSER_REFUSALS = {
    "not_found", "outside_roots", "launcher_identity_mismatch",
    "sandbox_or_userns_unavailable", "wrong_owner_or_mode",
}
_PROGRAM_REFUSALS = {
    "program_not_found": "not_found",
    "unaudited_target_outside_program_roots": "outside_roots",
}


def _browser_refusal(error):
    detail = getattr(error, "detail", error.code)
    if detail in _BROWSER_REFUSALS:
        return detail
    return _PROGRAM_REFUSALS.get(detail, "launcher_identity_mismatch")


def _sysctl_zero(path):
    try:
        return Path("/proc/sys", path).read_bytes().strip() == b"0"
    except OSError:
        return False


def _chrome_sandbox_disabled(image):
    # AppArmor's global switch alone cannot prove denial: Ubuntu allows user namespaces
    # per executable. Report a refusal only when a kernel-wide limit rules them out and
    # the packaged setuid helper cannot serve as a fallback.
    if not (_sysctl_zero("user/max_user_namespaces")
            or _sysctl_zero("kernel/unprivileged_userns_clone")):
        return False
    sandbox = Path(image["path"]).with_name("chrome-sandbox")
    try:
        metadata = sandbox.lstat()
        if (metadata.st_uid != 0 or not stat.S_ISREG(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != 0o4755
                or os.statvfs(sandbox).f_flag & os.ST_NOSUID):
            return True
        return b"NoNewPrivs:\t1" in Path("/proc/self/status").read_bytes().splitlines()
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _browser_root(query):
    if any(ord(char) < 32 or ord(char) == 127 for char in query):
        raise LaunchUnavailable("INVALID_BROWSER_QUERY")
    if query == "/" or (query.startswith("/") and all(
        part not in ("", ".", "..") for part in query.split("/")[1:]
    )):
        if "\\" not in query:
            return Path(query)
    if query.startswith((".", "~")) or any(char in query for char in "/\\:"):
        raise LaunchUnavailable("INVALID_BROWSER_QUERY")
    return None


def _account_root():
    uid = os.getuid()
    try:
        account = pwd.getpwuid(uid)
        home = _browser_root(account.pw_dir)
    except (KeyError, OSError, LaunchUnavailable):
        raise LaunchUnavailable("profile_account_unavailable") from None
    if account.pw_uid != uid or home is None or home == Path("/"):
        raise LaunchUnavailable("profile_account_unavailable")
    return home / ".config" / "google-chrome"


class BrowserInventory:
    def __init__(self, work):
        self._cursor_key = token_bytes(32)
        self._work = Path(work).resolve(strict=True)

    def _cursor(self, query, scope, inventory, candidate):
        return inventory + candidate + mac(
            self._cursor_key, json_bytes(["browser", query, scope, inventory, candidate]), "sha256"
        ).hex()

    def _candidates(self, query, root):
        from standpoint._native import HostError, browser_identity, installed_program_names

        candidates = {}
        rejected = []
        names = _BROWSER_NAMES.intersection(installed_program_names()) | _CHROME_NAMES
        for name in sorted(names):
            if root is None and query.casefold() not in name:
                continue
            chrome = name in _CHROME_NAMES
            try:
                image = json.loads(browser_identity(name)) if chrome else resolve_program([name])
            except HostError as error:
                rejected.append({"name": name, "reason": _browser_refusal(error)})
                continue
            if chrome and _chrome_sandbox_disabled(image):
                rejected.append({"name": name, "reason": "sandbox_or_userns_unavailable"})
                continue
            key = image["dev"], image["ino"]
            if key not in candidates or (chrome and not candidates[key]["capabilities"]):
                candidates[key] = {
                    "candidate_id": digest(json_bytes(image)), "name": name,
                    "executable": name if chrome else image["path"],
                    "resolution": {"status": "resolved", "image": image},
                    "graphical_status": "unverified",
                    "capabilities": ["observe", "click", "type", "key"] if chrome else [],
                    "limitations": ["window_unverified"] if chrome else ["browser_adapter_unverified"],
                }
        return list(candidates.values()), rejected

    def _profiles(self, root):
        from standpoint._native import HostError, browser_profile_metadata

        try:
            metadata = browser_profile_metadata(root if root is not None else _account_root(), self._work)
        except HostError as error:
            if root is not None or error.code != "profile_unavailable":
                raise
            metadata = []
        return [{"profile_id": identity, "label": label} for identity, label in metadata]

    def list(self, *, query="", include_profiles=False, cursor=None, limit=25):
        from standpoint._native import HostError

        root = _browser_root(query)
        scope = "root" if root is not None else "account" if include_profiles is True else "executables"
        if cursor is not None:
            if len(cursor) != 192 or not compare_digest(
                self._cursor(query, scope, cursor[:64], cursor[64:128]).encode(), cursor.encode()
            ):
                raise InvalidCursor("invalid cursor")
        try:
            candidates, rejected = self._candidates(query, root)
            if scope != "executables":
                chrome = [row for row in candidates if row["capabilities"]]
                if chrome:
                    profiles = self._profiles(root)
                    for row in chrome:
                        row["profiles"] = profiles
        except ImportError:
            raise LaunchUnavailable("LAUNCH_INVENTORY_UNAVAILABLE") from None
        except HostError as error:
            if error.code in {"profile_busy", "profile_path_unproved", "profile_replaced",
                              "profile_clone_overlap", "profile_unavailable"}:
                if cursor is not None:
                    raise InvalidCursor("stale cursor") from None
                raise LaunchUnavailable(error.code) from None
            if error.code == "metadata_limit":
                raise LaunchUnavailable(error.code) from None
            raise
        inventory = digest(json_bytes(candidates))
        if cursor is not None:
            if cursor[:64] != inventory:
                raise InvalidCursor("stale cursor")
            for index, row in enumerate(candidates):
                if cursor[64:128] == row["candidate_id"]:
                    candidates = candidates[index + 1:]
                    break
            else:
                raise InvalidCursor("invalid cursor")
        next_cursor = (self._cursor(query, scope, inventory, candidates[limit - 1]["candidate_id"])
                       if len(candidates) > limit else None)
        return {"candidates": candidates[:limit], "next_cursor": next_cursor, "rejected": rejected}


class PreparedVmInventory:
    def __init__(self, registry):
        self._registry = registry

    def list(self, *, query=""):
        result = self._registry.list()
        query = query.casefold()
        result["candidates"] = [
            row for row in result["candidates"]
            if query in row["preparation_id"].casefold() or query in row["label"].casefold()
        ]
        return result
