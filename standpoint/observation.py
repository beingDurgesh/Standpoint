"""Public observation projections and owner-private evidence."""

import json
import os
import re
import stat

from standpoint.session import digest, json_bytes, require


SCHEMA = "standpoint.observation/v1"
PNG = "image/png"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
# The native RGB extent is bounded independently. Allow encoder overhead at that limit.
IMAGE_LIMIT = 33 * 1024 * 1024
DESCRIPTION_LIMIT = 64 * 1024
RASTER_ACTIONS = ("click_at", "key_visible", "type_visible")
COMPACT_TARGET_LIMIT = 6


class ObservationEvidence:
    def __init__(self, directory, owner, *, directory_identity=None, prefix=""):
        self.directory, self.owner = directory, owner
        self.directory_identity = directory_identity
        self.prefix = prefix

    def _check_directory(self, fd, *, pin=False):
        current = os.fstat(fd)
        if self.directory_identity is None and pin:
            self.directory_identity = current
        require(self.directory_identity is not None and os.path.samestat(self.directory_identity, current),
                "observation evidence directory changed")

    @staticmethod
    def _read(fd, name, sha256, limit):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                    and 0 < info.st_size <= limit, "unsafe observation evidence")
            data = stream.read(limit + 1)
            require(len(data) == info.st_size and digest(data) == sha256, "observation evidence digest mismatch")
        return data

    def publish(self, data, extension, limit):
        from standpoint.cli import _directory_fd, _publish_bytes, _require_same_directory

        require(0 < len(data) <= limit, "observation evidence outside size bound")
        sha256 = digest(data)
        name = f"{sha256}.{extension}"
        with _directory_fd(self.directory) as fd:
            self._check_directory(fd, pin=True)
            try:
                _publish_bytes(self.directory / name, data, directory_fd=fd)
            except FileExistsError:
                # Another observation may already have published these exact bytes.
                self._read(fd, name, sha256, limit)
                _require_same_directory(self.directory, fd)
        return {"path": self.prefix + name, "sha256": sha256}

    def read_image(self, reference, identity):
        from standpoint.cli import _directory_fd, _require_same_directory

        if identity != self.owner or not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
            return None
        sha256 = reference["sha256"]
        if not isinstance(sha256, str) or re.fullmatch(r"[a-f0-9]{64}", sha256) is None:
            return None
        name = f"{sha256}.png"
        if reference["path"] != self.prefix + name:
            return None
        try:
            with _directory_fd(self.directory) as fd:
                self._check_directory(fd)
                data = self._read(fd, name, sha256, IMAGE_LIMIT)
                _require_same_directory(self.directory, fd)
            return data if data.startswith(PNG_MAGIC) else None
        except (OSError, ValueError):
            return None


def public_target(identity, role, name, bounds, *, enabled, focused, editable, source, actions):
    return {"id": identity, "role": role, "name": name, "box": dict(zip(("x", "y", "w", "h"), bounds, strict=True)),
            "enabled": enabled, "focused": focused, "editable": editable, "source": source, "actions": actions}


def _program_witness(frame, meta):
    read = getattr(frame, "program_editable", None)
    if not callable(read):
        return None, "ax_bridge_unavailable"
    try:
        witness = json.loads(read())
        require(witness["frame_id"] == meta["frame_id"], "foreign Program witness")
        return witness, None
    except (OSError, ValueError, KeyError, TypeError):
        return None, "ax_witness_unavailable"


def _frame_box(bounds, meta):
    x, y, w, h = bounds
    return (all(type(v) is int for v in bounds) and x >= 0 and y >= 0
            and 0 < w <= meta["width"] - x and 0 < h <= meta["height"] - y)


def _edit_witness(edit, reason, meta):
    if edit is None:
        return None, reason
    try:
        if edit["status"] == "unavailable":
            reason = edit["reason"]
            require(isinstance(reason, str) and re.fullmatch(r"[a-z_]{1,64}", reason),
                    "invalid editable reason")
            return None, reason
        require(edit["status"] == "available" and edit["element_id"] == "edit-" + meta["frame_id"]
                and _frame_box(edit["bounds"], meta)
                and edit["enabled"] is True and edit["visible"] is True and type(edit["focused"]) is bool,
                "invalid editable geometry or state")
        text, caret, selection = edit["text"], edit["caret"], edit["selection"]
        require(isinstance(text, str) and len(text) <= 4096 and type(caret) is int and 0 <= caret <= len(text)
                and (selection is None or isinstance(selection, list) and len(selection) == 2
                     and all(type(n) is int for n in selection) and 0 <= selection[0] < selection[1] <= len(text)),
                "invalid editable text")
        # Keep the existing editable snapshot independent of the click inventory.
        return {key: value for key, value in edit.items() if key != "click_targets"}, None
    except (OSError, ValueError, KeyError, TypeError):
        return None, "ax_witness_unavailable"


def program_editable(frame, meta):
    """Read the resident's editable witness for this ordinary publication."""
    witness, reason = _program_witness(frame, meta)
    return _edit_witness(witness, reason, meta)


def _program_click_targets(witness, meta, input_available):
    if witness is None:
        return []
    try:
        targets = []
        rows = witness.get("click_targets", [])
        require(isinstance(rows, list), "invalid Program target inventory")
        for index, (role, name, bounds, focused) in enumerate(rows):
            require(role in ("button", "togglebutton", "menuitem", "row") and isinstance(name, str)
                    and _frame_box(bounds, meta) and type(focused) is bool,
                    "invalid Program click target")
            targets.append(public_target(f"click-{meta['frame_id']}-{index}", role, name, bounds,
                                         enabled=True, focused=focused, editable=False, source="atspi",
                                         actions=["click"] if input_available else []))
        return targets
    except (ValueError, KeyError, TypeError):
        return []


def _image(frame, evidence):
    try:
        png = frame.encode_png()
        require(isinstance(png, bytes) and png.startswith(PNG_MAGIC), "invalid observation PNG")
        ref = evidence.publish(png, "png", IMAGE_LIMIT)
        return {"mime_type": PNG, "sha256": ref["sha256"], "evidence": ref}
    except (OSError, ValueError):
        return {"status": "failed"}


def _ocr(frame, meta, text):
    try:
        if text is None:
            text = frame.ocr((0, 0, meta["width"], meta["height"]))
        require(isinstance(text, str) and len(text.encode("utf-8")) <= DESCRIPTION_LIMIT, "invalid OCR output")
        return {"status": "available", "text": text, "blocks": []}
    except (OSError, ValueError) as error:
        if getattr(error, "code", None) in {"ocr_binary_unavailable", "ocr_data_unavailable"}:
            return {"status": "unavailable"}
        return {"status": "failed"}


def _visual_targets(frame, meta, labelled):
    try:
        inventory = frame.marks(include_ocr=labelled)
        require(inventory["source"] == "visual" and inventory["coordinate_space"] == "frame"
                and inventory["frame_id"] == meta["frame_id"] and inventory["rgb_sha256"] == meta["sha256"]
                and (inventory["width"], inventory["height"]) == (meta["width"], meta["height"]),
                "foreign visual inventory")
        targets = []
        seen = set()
        for mark in inventory["marks"]:
            identity, bounds = mark["id"], mark["box"]
            require(isinstance(identity, str) and identity and identity not in seen and _frame_box(bounds, meta),
                    "invalid visual mark")
            seen.add(identity)
            label = mark.get("label") or {}
            name = label["text"] if label.get("trusted") is False else ""
            targets.append(public_target(identity, "region", name, bounds, enabled=True, focused=False,
                                         editable=False, source="visual", actions=["click_at"]))
        return targets, {key: inventory[key] for key in ("inventory_version", "limit", "scan_complete",
                                                         "truncated", "omitted")}
    except (AttributeError, OSError, ValueError, KeyError, TypeError):
        return [], None


def public_observation(context, identity, meta, frame, evidence, *, kind, modal=False, include=None,
                       targets=(), source="none", input_available=False, ocr_text=None, limitations=(),
                       program_save=False, raster=False, compact=False, retained_targets=None):
    include = {"image", "ocr", "structure", "targets", "description"} if include is None else set(include)
    limitations = list(limitations)
    if kind == "program" and source == "none" and (input_available or {"structure", "targets"} & include):
        witness, reason = _program_witness(frame, meta)
        edit, reason = _edit_witness(witness, reason, meta)
        clicks = _program_click_targets(witness, meta, input_available)
        if edit is None:
            limitations.append(reason)
        else:
            actions = []
            if input_available and edit["focused"] and edit["selection"] is None:
                actions.append("type")
            if input_available and edit["focused"] and program_save:
                actions.append("key")
            # The public target's display string carries the visible value for
            # this textbox, including a positively observed empty string.
            target = public_target(edit["element_id"], "textbox", edit["text"], edit["bounds"],
                                   enabled=True, focused=edit["focused"], editable=True, source="atspi",
                                   actions=actions)
            targets = (target,)
        if edit is not None or clicks:
            source = "atspi"
        targets = (*targets, *clicks)
        input_available = any(target["actions"] for target in targets)
    visual, mark_limits = _visual_targets(frame, meta, "ocr" in include) if raster and compact else ([], None)
    raster_only = raster and not any(target["actions"] for target in targets)
    image = _image(frame, evidence) if "image" in include or (compact and raster_only) else {"status": "omitted"}
    if "sha256" not in image and ("image" in include or (compact and raster_only)):
        raster = False
        visual = []
        mark_limits = None
    ocr = _ocr(frame, meta, ocr_text) if "ocr" in include else {"status": "omitted"}
    if "status" in image and (not compact or image["status"] != "omitted"):
        limitations.append("image_" + image["status"])
    if ocr["status"] != "available" and (not compact or "ocr" in include):
        limitations.append("ocr_" + ocr["status"])
    structure = {"source": "none"}
    if "structure" not in include:
        limitations.append("structure_omitted")
    elif source == "none":
        limitations.append("structure_unavailable")
    inventory = [*targets, *visual] if compact else list(targets) if "targets" in include else []
    omitted = 0
    if compact and "targets" not in include:
        ordered = sorted(inventory, key=lambda row: (not row["focused"], not bool(row["actions"])))
        inventory = ordered[:COMPACT_TARGET_LIMIT]
        if visual and not any(row["source"] == "visual" for row in inventory):
            inventory[-1] = visual[0]
        omitted = len(ordered) - len(inventory)
    if retained_targets is not None:
        retained_targets.extend(inventory)
    if compact and "targets" not in include:
        inventory = [dict(row, name=row["name"][:64]) for row in inventory]
    inventory_sha = digest(json_bytes(inventory))
    if "structure" in include and source != "none":
        structure = {"source": source}
        structure.update({"inventory_sha256": inventory_sha} if compact else {"nodes": list(targets)})
    if "targets" not in include and not compact:
        limitations.append("targets_omitted")
    elif not inventory:
        limitations.append("targets_unavailable")
    actions = {action for target in inventory for action in target["actions"]}
    if compact and raster:
        actions.update(RASTER_ACTIONS)
    input_available = input_available or raster
    if not input_available:
        limitations.append("input_unavailable")
    effects = []
    if source == "atspi":
        if "type" in actions:
            effects.append("visible-buffer-insert")
        if "key" in actions:
            effects.append("persisted-program-bytes")
    elif source == "cdp":
        if "type" in actions:
            effects.append("structured-field-value")
        if any(target["editable"] and "click" in target["actions"] for target in inventory):
            effects.append("structured-field-focus")
        if "key" in actions or any(not target["editable"] and "click" in target["actions"]
                                   for target in inventory):
            effects.append("structured-document-change")
    if raster:
        effects.append("program-region-change")
    result = {
        "schema": SCHEMA, "session_id": context["session_id"], "observation_id": identity, "context": context,
        # The frame digest is SHA-256 of packed RGB24. The PNG and inventory have separate digests.
        "frame": {"id": meta["frame_id"], "sequence": meta["sequence"], "generation": meta["sequence"],
                  "geometry_epoch": meta["geometry_epoch"], "width": meta["width"], "height": meta["height"],
                  "sha256": meta["sha256"], "coordinate_space": "guest" if kind == "vm" else "surface"},
        "surface": {"kind": kind, "mode": {"browser": "private_profile", "vm": "guest_viewer"}.get(kind, "owned"),
                    "window_id": str(meta["xid"]), "modal": modal},
        "capabilities": {"image": "sha256" in image, "ocr": ocr["status"] == "available",
                         "cdp": structure["source"] == "cdp" or any(t["source"] == "cdp" for t in inventory),
                         "atspi": structure["source"] == "atspi" or any(t["source"] == "atspi" for t in inventory),
                         "input": input_available,
                         "actions": sorted(actions),
                         "effects": effects},
        "image": image, "ocr": ocr, "structure": structure, "targets": inventory,
        "inventory_sha256": inventory_sha, "limitations": limitations,
    }
    if compact:
        if omitted:
            result["targets_omitted"] = omitted
        if mark_limits is not None:
            result["visual_marks"] = mark_limits
        for key in ("image", "ocr", "structure"):
            if key not in include and not (key == "image" and raster_only):
                result.pop(key)
        result["capabilities"]["atspi"] = source == "atspi"
        result["capabilities"]["cdp"] = source == "cdp"
    return result
