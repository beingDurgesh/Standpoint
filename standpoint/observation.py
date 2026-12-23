"""Public observation projections and owner-private evidence."""

import json
import os
import re
import stat
import time
from uuid import uuid4

from standpoint.program import _CALCULATOR_BUTTONS, _dispatch_span
from standpoint.protocol import CLIPBOARD_ACTIONS, program_ax_state
from standpoint.session import digest, json_bytes, require


SCHEMA = "standpoint.observation/v1"
TARGET_PAGE_SCHEMA = "standpoint.observation.targets-page/v1"
TEXT_PAGE_SCHEMA = "standpoint.observation.text-page/v1"
PNG = "image/png"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
# The native RGB extent is bounded independently. Allow encoder overhead at that limit.
IMAGE_LIMIT = 33 * 1024 * 1024
DESCRIPTION_LIMIT = 64 * 1024
POINTER_ACTIONS = ("scroll", "drag", "double_click", "right_click")
RASTER_ACTIONS = ("click_at", "key_visible", "type_visible", *POINTER_ACTIONS, "hold")
CLICK_AT_FALLBACK = "click_at_fallback:"
TEXT_RECEIVER_EFFECTS = {"single_line": "exact-text-single-line", "multiline": "exact-text-multiline"}
CLIPBOARD_EFFECTS = {kind: f"private-clipboard-{kind}" for kind in sorted(CLIPBOARD_ACTIONS)}
TEXT_RECEIVER_LIMITS = {"literal_tab_unsupported", "multiline_text_unsupported",
                        "text_keymap_only", "text_receiver_unproved"}
BROWSER_FIRST_PAINT_PENDING = "browser_first_paint_pending"
# A joined native witness found an initial document barrier or a blank canvas.
# OCR and visual labels wait for a successor frame while semantic targets remain available.
BROWSER_VISUAL_PENDING = "browser_visual_pending"
COMPACT_TARGET_LIMIT = 24
_COMPACT_CALCULATOR_LIMIT = 12
_COMPACT_EDITABLE_PROGRAM_LIMIT = 12
_CALCULATOR_KEYPAD = frozenset("0123456789+=")
_OCR_UNAVAILABLE = {"ocr_unavailable", "ocr_binary_unavailable", "ocr_data_unavailable"}
_OCR_LIMITATIONS = _OCR_UNAVAILABLE | {"ocr_label_limit", "ocr_no_text", "ocr_timeout"}
_OCR_BLOCK_AMBIGUOUS = "ocr_block_ambiguous"
_OCR_MARK_TEXT_LIMIT = 128  # Match the native crop label bound.
# Tesseract treats confidence below 0.7 as low enough to retry inverted text.
_OCR_READABLE_CONFIDENCE = 70

_NS_PER_SECOND = 1_000_000_000


def observation_lifetime(scale):
    return min(300, 180 * scale)


def observation_expiry(scale):
    return time.monotonic_ns() + round(observation_lifetime(scale) * _NS_PER_SECOND)


def observation_remaining_ns(expires_ns):
    return expires_ns - time.monotonic_ns()


def compact_browser_tabs(tabs):
    """Keep title and origin text short even for pages with noisy metadata."""
    result = []
    for tab in tabs:
        origin = tab["origin"]
        # Schemes and runs of up to three digits have compact encodings. Budget
        # every other origin character individually and reserve room for the keys.
        units = re.findall(r"https?://|[0-9]{1,3}|.", origin)
        origin_units = len(units)
        if origin_units > 20:
            origin = "".join(units[:17]) + "..."
            origin_units = 20
        title = []
        budget = min(12, 22 - origin_units)
        for char in tab["title"]:
            if not char.isprintable():
                continue
            budget -= 2 if char in {'"', '\\'} else len(char.encode())
            if budget < 0:
                break
            title.append(char)
        row = dict(index=tab["index"], title="".join(title), origin=origin, active=tab["active"])
        if row["active"] and tab.get("visual_status") == "visual_unpainted":
            row["visual_status"] = "visual_unpainted"
        result.append(row)
    return result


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


def public_target(identity, role, name, bounds, *, enabled, focused, editable, source, actions, select=None):
    if role == "slider" and source == "cdp":
        # A focused slider takes its value through type. No key effect names a slider value.
        actions = [action for action in actions if action != "key"]
    row = {"id": identity, "role": role, "name": name, "box": dict(zip(("x", "y", "w", "h"), bounds, strict=True)),
           "enabled": enabled, "focused": focused, "editable": editable, "source": source, "actions": actions}
    if select is not None:
        row["select"] = select
    return row


def _read_program_witness(frame, meta):
    """Read the raw raster grant and the AX witness eligible for semantic use."""
    read = getattr(frame, "program_editable", None)
    reason = "ax_bridge_unavailable"
    if not callable(read):
        return None, None, reason, {"ax_readiness": "unavailable", "reason": reason}
    try:
        witness = json.loads(read())
        require(witness["frame_id"] == meta["frame_id"]
                and all(_frame_box(box, meta) for box in witness.get("popups", ())), "foreign Program witness")
        ax = program_ax_state(witness)
        require(ax or "raster_input" not in witness, "missing Program raster readiness")
        if ax.get("ax_readiness") in ("pending", "unavailable"):
            return witness, None, ax["reason"], ax
        return witness, witness, None, ax
    except (OSError, ValueError, KeyError, TypeError):
        reason = "ax_witness_unavailable"
        return None, None, reason, {"ax_readiness": "unavailable", "reason": reason}


def _program_witness(frame, meta):
    _, witness, reason, ax = _read_program_witness(frame, meta)
    return witness, reason, ax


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
        click_fields = {"click_targets", "click_budget_omitted", "click_budget_omitted_count",
                        "click_inventory_changed", "ax_tree_cut", "ax_coverage", "popups"}
        return {key: value for key, value in edit.items() if key not in click_fields}, None
    except (OSError, ValueError, KeyError, TypeError):
        return None, "ax_witness_unavailable"


def program_editable(frame, meta):
    """Read the resident's editable witness for this ordinary publication."""
    witness, reason, _ = _program_witness(frame, meta)
    return _edit_witness(witness, reason, meta)


def _program_raster_actions(witness, ax, edit, *, editor):
    readiness, reason = ax.get("ax_readiness"), ax.get("reason")
    # Window-scoped AX can still be joined on an incomplete tree. The resident
    # supplies a separate raster grant for unregistered non-editors and legacy captures.
    scoped = readiness == "unavailable" and witness.get("ax_scope") in ("window", "spreadsheet")
    fallback = not editor and (readiness, reason) in (
        ("pending", "ax_app_unregistered"), ("unavailable", "ax_bridge_unavailable"),
    )
    if readiness != "ready" and not scoped and not fallback:
        return set()
    raster = witness.get("raster_input")
    if not isinstance(raster, dict):
        return set()
    actions = {"click_at", *POINTER_ACTIONS} if raster.get("pointer") is True else set()
    if raster.get("key") is True:
        actions.update(("key_visible", "hold") if actions else ("key_visible",))
    if raster.get("text") is True and (not editor or edit is not None and edit["focused"]):
        actions.add("type_visible")
    return actions


def _program_click_targets(witness, meta, input_available, click_filter, refusals):
    if witness is None:
        return [], False, None
    try:
        targets = []
        click_refusals = {}
        rows = witness.get("click_targets", [])
        omitted = witness.get("click_budget_omitted", False)
        require(isinstance(rows, list) and type(omitted) is bool, "invalid Program target inventory")
        for index, (role, name, bounds, focused) in enumerate(rows):
            require(role in ("button", "togglebutton", "menuitem", "row") and isinstance(name, str)
                    and _frame_box(bounds, meta) and type(focused) is bool,
                    "invalid Program click target")
            target = public_target(f"click-{meta['frame_id']}-{index}", role, name, bounds,
                                   enabled=True, focused=focused, editable=False, source="atspi",
                                   actions=["click"] if input_available else [])
            if target["actions"] and click_filter is not None:
                verdict = click_filter(target)
                if isinstance(verdict, str) and verdict:
                    click_refusals[target["id"]] = verdict
                if not verdict or isinstance(verdict, str):
                    target["actions"] = []
            targets.append(target)
        count = witness.get("click_budget_omitted_count")
        known_count = omitted and witness.get("ax_readiness") == "ready" and type(count) is int and count > 0
        refusals.update(click_refusals)
        return targets, omitted, count if known_count else None
    except (ValueError, KeyError, TypeError):
        return [], False, None


_AX_CUT_REASONS = ("ax_node_budget", "ax_child_limit", "ax_depth_limit", "ax_walk_deadline", "ax_viewport_unproved")


def _program_coverage(witness, ax, cut_count):
    coverage = witness.get("ax_coverage")
    if not isinstance(coverage, dict):
        return None
    scope = "spreadsheet" if witness.get("ax_scope") == "spreadsheet" else "window"
    if coverage.get("scope") != scope:
        return None
    fields = {"scope", "status", "reasons"}
    status, reasons = coverage.get("status"), coverage.get("reasons")
    cut = witness.get("ax_tree_cut")
    readiness = ax.get("ax_readiness")
    if status == "unavailable":
        if (coverage.keys() == fields and scope == "window" and readiness == "unavailable"
                and ax.get("reason") in ("ax_deadline", "ax_tree_incomplete")
                and reasons == [ax["reason"]] and cut is None):
            return coverage
        return None
    if readiness != "ready":
        reason = ax.get("reason")
        if (scope != "spreadsheet" or readiness != "unavailable" or witness.get("status") != "unavailable"
                or witness.get("reason") != reason or reason in ("ax_witness_unavailable", "ax_bridge_unavailable")):
            return None
    if status == "complete" and coverage.keys() == fields and reasons == [] and cut is None:
        return coverage
    count = coverage.get("omitted_subtrees")
    if (status == "partial" and coverage.keys() == fields | {"omitted_subtrees"}
            and type(count) is int and count == cut_count
            and isinstance(reasons, list) and 0 < len(reasons) <= len(_AX_CUT_REASONS)
            and all(reason in _AX_CUT_REASONS for reason in reasons) and len(set(reasons)) == len(reasons)):
        return coverage
    return None


def _program_tree_cut(witness, meta):
    """Return a validated subtree count and limitations for a bounded AT-SPI walk."""
    cut = witness.get("ax_tree_cut")
    if cut is None:
        return None, []
    try:
        count, rows, request = cut["count"], cut["subtrees"], cut["request"]
        require(type(count) is int and count > 0 and isinstance(rows, list) and len(rows) <= min(count, 8)
                and request in ("focus_then_observe", "unavailable"), "invalid AX tree cut")
        names = ["ax_tree_cut", f"ax_tree_cut_count:{count}", f"ax_tree_cut_request:{request}"]
        for reason, role, name, bounds in rows:
            require(reason in _AX_CUT_REASONS and isinstance(role, str) and re.fullmatch(r"[a-z][a-z _-]{0,47}", role)
                    and isinstance(name, str) and len(name) <= 64
                    and (bounds is None or isinstance(bounds, list) and len(bounds) == 4
                         and all(type(value) is int for value in bounds)), "invalid AX tree cut")
            label = f"ax_tree_cut:{reason}:{role}:{name}"
            if bounds is not None and _frame_box(bounds, meta):
                label += "@" + ",".join(map(str, bounds))
            names.append(label)
        return count, names
    except (KeyError, TypeError, ValueError):
        return None, ["ax_tree_cut"]


def _image(frame, evidence):
    try:
        png = frame.encode_png()
        require(isinstance(png, bytes) and png.startswith(PNG_MAGIC), "invalid observation PNG")
        ref = evidence.publish(png, "png", IMAGE_LIMIT)
        return {"mime_type": PNG, "sha256": ref["sha256"], "evidence": ref}
    except (OSError, ValueError):
        return {"status": "failed"}


def _ocr_failure(error):
    code = getattr(error, "code", None)
    if code == "ocr_invalid_lang":
        raise error
    detail = getattr(error, "detail", None)
    return detail if code == "ocr_unavailable" and detail in _OCR_UNAVAILABLE else code


def _ocr(frame, meta, text, options):
    try:
        blocks = []
        if text is None:
            area = (0, 0, meta["width"], meta["height"])
            read_blocks = getattr(frame, "ocr_blocks", None)
            if callable(read_blocks):
                text, raw_blocks = read_blocks(area, **options)
                require(isinstance(raw_blocks, (list, tuple)) and len(raw_blocks) <= 256, "invalid OCR blocks")
                for entry in raw_blocks:
                    require(isinstance(entry, (list, tuple)) and len(entry) == 2, "invalid OCR block")
                    block_text, bounds = entry
                    require(isinstance(block_text, str) and block_text
                            and len(block_text.encode("utf-8")) <= DESCRIPTION_LIMIT
                            and isinstance(bounds, (list, tuple)) and len(bounds) == 4
                            and _frame_box(bounds, meta), "invalid OCR block")
                    blocks.append({"text": block_text, "box": dict(zip(("x", "y", "w", "h"), bounds, strict=True))})
            else:
                text = frame.ocr(area, **options)
        require(isinstance(text, str) and len(text.encode("utf-8")) <= DESCRIPTION_LIMIT, "invalid OCR output")
        return {"status": "available", "text": text, "blocks": blocks}, None
    except (OSError, TypeError, ValueError) as error:
        reason = _ocr_failure(error)
        return {"status": "unavailable" if reason in _OCR_UNAVAILABLE else "failed"}, reason


def _box_intersection(a, b):
    left, top = max(a["x"], b["x"]), max(a["y"], b["y"])
    right = min(a["x"] + a["w"], b["x"] + b["w"])
    bottom = min(a["y"] + a["h"], b["y"] + b["h"])
    return max(0, right - left) * max(0, bottom - top)


def _box_iou(a, b):
    intersection = _box_intersection(a, b)
    return intersection / (a["w"] * a["h"] + b["w"] * b["h"] - intersection) if intersection else 0


def _visual_inventory(inventory, meta):
    require(inventory["source"] == "visual" and inventory["coordinate_space"] == "frame"
            and inventory["frame_id"] == meta["frame_id"] and inventory["rgb_sha256"] == meta["sha256"]
            and (inventory["width"], inventory["height"]) == (meta["width"], meta["height"]),
            "foreign visual inventory")
    geometry = []
    seen = set()
    for mark in inventory["marks"]:
        identity, bounds = mark["id"], mark["box"]
        require(isinstance(identity, str) and identity and identity not in seen and _frame_box(bounds, meta),
                "invalid visual mark")
        seen.add(identity)
        geometry.append((identity, tuple(bounds)))
    limits = {key: inventory[key] for key in ("inventory_version", "limit", "scan_complete", "truncated", "omitted")}
    return geometry, limits


def _uncovered_mark_indices(geometry, semantic_boxes):
    indices = []
    for index, (_, bounds) in enumerate(geometry):
        box = dict(zip(("x", "y", "w", "h"), bounds, strict=True))
        if not any(_box_iou(box, semantic) >= 0.5 for semantic in semantic_boxes):
            indices.append(index)
    return indices


def _visual_targets(frame, meta, semantic_boxes):
    try:
        geometry, limits = _visual_inventory(frame.marks(), meta)
    except (AttributeError, OSError, ValueError, KeyError, TypeError):
        return [], None, ()
    targets = [public_target(identity, "region", "", bounds, enabled=True, focused=False,
                             editable=False, source="visual", actions=["click_at"])
               for identity, bounds in (geometry[index] for index in _uncovered_mark_indices(geometry, semantic_boxes))]
    return targets, limits, geometry


def _mark_centre_in(box, elements):
    x, y = box["x"] + box["w"] // 2, box["y"] + box["h"] // 2
    return any(b["x"] <= x < b["x"] + b["w"] and b["y"] <= y < b["y"] + b["h"] for b in elements)


def _join_ocr_blocks(selected, geometry, blocks):
    matches = {identity: [] for identity in selected}
    mark_boxes = [(identity, dict(zip(("x", "y", "w", "h"), bounds, strict=True))) for identity, bounds in geometry]
    for block in blocks:
        box = block["box"]
        block_area = box["w"] * box["h"]
        overlaps = [(identity, mark_box, 4 * area >= 3 * block_area) for identity, mark_box in mark_boxes
                    if (area := _box_intersection(box, mark_box))]
        covering_boxes = [mark_box for _, mark_box, covers_text in overlaps if covers_text]
        # A substantial overlap can enclose smaller marks made from the same glyphs.
        candidates = [
            (identity, covers_text) for identity, mark_box, covers_text in overlaps
            if covers_text or not any(
                _box_intersection(mark_box, outer) == mark_box["w"] * mark_box["h"]
                for outer in covering_boxes
            )
        ]
        for identity, covers_text in candidates:
            if identity in matches:
                matches[identity].append((block, covers_text, len(candidates)))
    reasons = set()
    for identity, candidates in matches.items():
        if not candidates:
            continue
        row = selected[identity]
        block, covers_text, mark_count = candidates[0]
        if len(candidates) != 1 or mark_count != 1:
            row["label_reason"] = _OCR_BLOCK_AMBIGUOUS
            reasons.add(_OCR_BLOCK_AMBIGUOUS)
            continue
        if covers_text and len(block["text"]) <= _OCR_MARK_TEXT_LIMIT:
            row["name"] = block["text"]
    return reasons


def _label_retained_marks(frame, meta, rows, geometry, limits, options, *, require_inventory=False,
                          confidence=None):
    selected = {row["id"]: row for row in rows if row["source"] == "visual" and not row["name"]}
    scored = selected if confidence is None else selected | {row["id"]: row for row in rows if row["id"] in confidence}
    reasons = set()
    if not scored:
        return reasons
    indices = [index for index, (identity, _) in enumerate(geometry) if identity in scored]
    try:
        label_selected = getattr(frame, "_label_marks", None)
        selected_batch = callable(label_selected)
        inventory = (label_selected(indices, **options) if selected_batch
                     else frame.marks(include_ocr=True, **options))
        try:
            same_inventory = _visual_inventory(inventory, meta) == (geometry, limits)
        except (ValueError, KeyError, TypeError):
            same_inventory = False
        if not same_inventory:
            return None if require_inventory else reasons
        updates = []
        for index in indices:
            mark = inventory["marks"][index]
            label = mark.get("label") or {}
            name = label["text"] if label.get("trusted") is False else ""
            identity = mark["id"]
            if identity in selected:
                updates.append((selected[identity], name, mark.get("label_reason")))
            if (confidence is not None and identity in confidence and name
                    and scored[identity]["name"] in ("", name)
                    and type(score := label.get("confidence")) is int and 0 <= score <= 100):
                confidence[identity] = score
        ocr = inventory.get("ocr") or {}
        crop_reasons = {reason for _, _, reason in updates} | {ocr.get("code"), ocr.get("reason")}
        unavailable = None
        if ocr.get("status") == "unavailable":
            unavailable = next((code for code in (ocr.get("reason"), ocr.get("code")) if code in _OCR_UNAVAILABLE),
                               "ocr_unavailable")
            crop_reasons.add(unavailable)
        if crop_reasons & _OCR_UNAVAILABLE:
            crop_reasons.add("ocr_unavailable")
        for row, name, reason in updates:
            row["name"] = name
            if not name and reason is None:
                reason = unavailable
            if reason:
                row.setdefault("label_reason", reason)
        if skipped := sum(reason == "ocr_label_limit" for _, _, reason in updates):
            # Legacy frames label the entire raw inventory in one batch.
            cap = len(updates) - skipped if selected_batch else sum(
                mark.get("label_reason") != "ocr_label_limit" for mark in inventory["marks"]
            )
            reasons.add(f"ocr_label_limit:cap={cap},skipped={skipped}")
        reasons.update(crop_reasons & _OCR_LIMITATIONS)
    except (AttributeError, OSError, ValueError, KeyError, TypeError) as error:
        reason = _ocr_failure(error)
        if reason in _OCR_UNAVAILABLE:
            reasons.add("ocr_unavailable")
            for row in selected.values():
                row.setdefault("label_reason", reason)
        if reason in _OCR_LIMITATIONS:
            reasons.add(reason)
    return reasons


def _label_targets(frame, meta, rows, geometry, limits, ocr, reason, options, *, require_inventory=False,
                   confidence=None):
    if reason in _OCR_UNAVAILABLE:
        for row in rows:
            if row["source"] == "visual" and not row["name"]:
                row.setdefault("label_reason", reason)
        return {"ocr_unavailable", reason}
    reasons = set()
    if blocks := ocr.get("blocks"):
        selected = {row["id"]: row for row in rows if row["source"] == "visual"}
        reasons.update(_join_ocr_blocks(selected, geometry, blocks))
    options_for_projection = {"require_inventory": True} if require_inventory else {}
    if confidence is not None:
        options_for_projection["confidence"] = confidence
    crops = _label_retained_marks(frame, meta, rows, geometry, limits, options, **options_for_projection)
    return None if crops is None else reasons | crops


def _ocr_options(frame, languages, expires_ns):
    options = {} if languages is None else {"languages": languages}
    if expires_ns is not None and (budget := getattr(frame, "ocr_budget", None)):
        options["budget"] = budget(expires_ns)
    return options


def _compact_names(rows):
    return [dict(row, name=row["name"][:64]) for row in rows]


class CompactTargetPages:
    """Keep the compact tail in its capture order and label it as pages are read."""

    def __init__(self, rows, limit, label):
        self.rows = rows
        self.limit = limit
        self.label = label
        self.cursors = tuple(uuid4().hex for _ in range(0, len(rows), limit))
        self.rendered = {}

    def index(self, cursor):
        try:
            return self.cursors.index(cursor)
        except ValueError:
            return None

    def read(self, index, frame, expires_ns):
        start = index * self.limit
        rows = [row.copy() for row in self.rows[start:start + self.limit]]
        limitations = self.label(frame, rows, expires_ns)
        if limitations is None:
            return None
        result = {"targets": _compact_names(rows), "targets_omitted": len(self.rows) - start - len(rows)}
        if limitations:
            result["limitations"] = sorted(limitations)
        return rows, result


def _target_order(row, calculator):
    # Keep the basic keypad available in the calculator's smaller compact inventory.
    calculator_button = calculator and row["source"] == "atspi" and row["role"] == "button"
    return (not row["actions"], not (calculator_button and row["name"] in _CALCULATOR_KEYPAD),
            not row["focused"],
            not (calculator_button and row["name"] in _CALCULATOR_BUTTONS))


def public_observation(context, identity, meta, frame, evidence, *, kind, modal=False, include=None,
                       targets=(), source="none", input_available=False, ocr_text=None, limitations=(),
                       program_save=None, calculator=False, raster=False, compact=False, retained_targets=None,
                       retained_raster_actions=None,
                       click_filter=None, windows=None, window_input=False, ocr_languages=None, ocr_expires_ns=None,
                       first_paint_pending=False, visual_pending=False, program_editor=False, visual_lane=False,
                       untold=None, popups=(), text_receiver=None, clipboard=False, target_pages=None, retained_click_refusals=None):
    include = {"image", "ocr", "structure", "targets", "description"} if include is None else set(include)
    clipboard = clipboard and (compact or "targets" in include)
    # Only the positive native witness on an owned, unmodal CDP document counts.
    # Painted-empty and unknown documents keep the ordinary visual path.
    visual_pending = (kind == "browser" and source == "cdp" and not modal
                      and (visual_pending is True or first_paint_pending is True))
    limitations = list(limitations)
    ax = {}
    coverage = None
    cut_limitations = []
    click_omission_count = None
    focused_edit = False
    clipboard_ready = clipboard and kind == "browser" and not modal and not visual_pending
    raster_actions = set(RASTER_ACTIONS) if raster and kind != "program" and (
        compact or kind == "browser" and visual_lane and "targets" in include) else set()
    # Include shapes the reply. With visual_lane, the Program raster grant is offered on every
    # target-bearing form. A partial view without targets stays reviewer-side.
    program_raster = kind == "program" and raster and (compact or visual_lane and "targets" in include)
    if kind == "program" and (source == "none" or program_raster):
        witness, semantic_witness, reason, ax = _read_program_witness(frame, meta)
        edit, reason = _edit_witness(semantic_witness, reason, meta)
        if reason == "ax_witness_unavailable":
            ax = {"ax_readiness": "unavailable", "reason": reason}
            semantic_witness = None
        elif witness is not None:
            popups = witness.get("popups", ())
            cut_count, cut_limitations = _program_tree_cut(witness, meta)
            coverage = _program_coverage(witness, ax, cut_count)
            if clipboard and not modal and edit is not None and edit["focused"]:
                clipboard_ready = witness.get("text_receiver") in TEXT_RECEIVER_EFFECTS
            if program_raster:
                raster_actions = _program_raster_actions(witness, ax, edit, editor=program_editor)
                focused_edit = edit is not None and edit["focused"]
                text_receiver = witness.get("text_receiver")
    click_refusals = {}
    if kind == "program" and source == "none" and (input_available or {"structure", "targets"} & include):
        clicks, click_budget_omitted, click_omission_count = _program_click_targets(
            semantic_witness, meta, input_available, click_filter, click_refusals)
        if click_budget_omitted:
            limitations.append("ax_click_budget_omitted")
        if semantic_witness is not None and semantic_witness.get("click_inventory_changed") is True:
            limitations.append("ax_click_inventory_changed")
        if semantic_witness is not None:
            limitations.extend(cut_limitations)
        if edit is None:
            limitations.append(reason)
        else:
            actions = []
            if input_available and edit["focused"] and edit["selection"] is None:
                actions.append("type")
            if input_available and edit["focused"] and program_save is not None and program_save(edit["text"]):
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
    needs_marks = (
        "click_at" in raster_actions and not visual_pending and ("targets" in include or compact and not include)
        and not any(target["name"].strip() or target["actions"] or target["editable"] and target["enabled"]
                    for target in targets)
    )
    if needs_marks:
        # A target-only view without usable elements includes the ordinary compact mark labels.
        compact = True
    window_shortcuts = bool(raster_actions)
    # Visual marks belong to the compact inventory. The full form keeps its AX rows.
    scan_marks = compact and "click_at" in raster_actions
    limit = _COMPACT_CALCULATOR_LIMIT if calculator else COMPACT_TARGET_LIMIT
    if kind == "program" and any("type" in target["actions"] for target in targets):
        # Leave room for the editor value and its focus and readiness fields.
        limit = min(limit, _COMPACT_EDITABLE_PROGRAM_LIMIT)
    labels_on_request = (source in {"cdp", "atspi"} and bool(targets) and not needs_marks
                         and not {"labels", "ocr"} & include)
    browser_complete = kind == "browser" and source == "cdp" and untold is not None
    program_complete = (kind == "program" and source == "atspi" and coverage is not None
                        and coverage["status"] == "complete" and not cut_limitations
                        and not witness.get("click_budget_omitted") and not witness.get("click_inventory_changed")
                        and not {"ax_click_budget_omitted", "ax_click_inventory_changed"}.intersection(limitations))
    offered = [row for row in targets if row["actions"]]
    sent, named, places = offered, [], ()
    if scan_marks and (browser_complete or program_complete) and not {"ocr", "description"} & include:
        if any(row["name"].strip() for row in offered):
            # Actionable elements precede raster marks in the compact order.
            offered.sort(key=lambda row: _target_order(row, calculator))
            split = len(offered) if "targets" in include else limit
            sent = offered[:split]
            named = [row["box"] for row in sent if row["name"].strip()]
            places = [*(untold or ()), *(dict(zip("xywh", popup, strict=True)) for popup in popups),
                      *(row["box"] for row in offered[split:])]
    if scan_marks:
        with _dispatch_span("marks", enabled=kind == "program"):
            semantic_boxes = [row["box"] for row in sent]
            visual, raw_limits, geometry = _visual_targets(frame, meta, semantic_boxes)
    else:
        visual, raw_limits, geometry = [], None, ()
    mark_limits = raw_limits.copy() if raw_limits is not None else None
    if mark_limits is not None and kind == "program":
        mark_limits["omitted"] += len(geometry) - len(visual)
    left_out, filterable = [], set()
    if named:
        kept = []
        for row in visual:
            box = row["box"]
            if any(_box_intersection(box, place) for place in places):
                kept.append(row)
            elif _mark_centre_in(box, named) or (browser_complete and labels_on_request):
                left_out.append(row)
            else:
                kept.append(row)
                filterable.add(row["id"])
        visual = kept
    mark_count = len(visual)
    image_reason = None
    if "image" in include:
        image_reason = "requested"
    elif compact and raster_actions and not visual and not any(target["actions"] for target in targets):
        image_reason = "no_actionable_target"
    image = _image(frame, evidence) if image_reason else {"status": "omitted"}
    if image_reason and "sha256" not in image:
        raster_actions.clear()
        visual, left_out = [], []
        mark_limits = None
    point_hints = {}
    if "click_at" in raster_actions:
        for target in targets:
            if target["id"] not in click_refusals:
                continue
            box = target["box"]
            midpoint = {"x": box["x"] + box["w"] // 2, "y": box["y"] + box["h"] // 2, "w": 1, "h": 1}
            if not any(row is not target and row["source"] == "atspi" and _box_intersection(midpoint, row["box"])
                       for row in targets):
                point_hints[target["id"]] = f"{CLICK_AT_FALLBACK}{target['id']}:{midpoint['x']},{midpoint['y']}"
    if retained_click_refusals is not None:
        retained_click_refusals.update(click_refusals)
    compact_targets = targets
    if visual:
        visual_boxes = [mark["box"] for mark in visual]
        compact_targets = [
            target for target in targets
            if target["source"] != "atspi" or target["actions"] or target["editable"]
            or not any(_box_iou(target["box"], box) >= 0.5 for box in visual_boxes)
        ]
    inventory = [*compact_targets, *visual] if compact else list(targets) if "targets" in include else []
    omitted = 0
    tail = []
    if compact:
        inventory.sort(key=lambda row: _target_order(row, calculator))
        if "targets" not in include:
            omitted = max(0, len(inventory) - limit)
            if target_pages is not None and omitted:
                tail = inventory[limit:]
            inventory = inventory[:limit]
            if mark_limits is not None:
                mark_limits["limit"] = min(mark_limits["limit"], limit)
    retained_marks = sum(row["source"] == "visual" for row in inventory) if mark_limits is not None else 0
    # Labels and OCR read the frame. Neither spawns on a frame proved blank.
    label_marks = retained_marks > 0 and not labels_on_request and not visual_pending
    read_ocr = "ocr" in include and (not visual_pending or ocr_text is not None)
    read_label_blocks = (label_marks and "labels" in include and ocr_text is None
                         and callable(getattr(frame, "ocr_blocks", None)))
    ocr_options = _ocr_options(frame, ocr_languages,
                               ocr_expires_ns if label_marks or (read_ocr and ocr_text is None) else None)
    ocr, reason = {"status": "omitted"}, None
    if read_ocr or read_label_blocks:
        with _dispatch_span("ocr" if read_ocr else "marks", enabled=kind == "program" and ocr_text is None):
            ocr, reason = _ocr(frame, meta, ocr_text, ocr_options)
    if "status" in image and (not compact or image["status"] != "omitted"):
        limitations.append("image_" + image["status"])
    if ocr["status"] != "available" and (not compact or "ocr" in include):
        limitations.append("ocr_" + ocr["status"])
    if kind == "browser":
        limitations.extend(
            f"unproved_browser_popup:{target['id']}"
            for target in inventory
            if target["source"] == "cdp" and target["id"].startswith("datalist-")
        )
    ocr_reasons = set()
    if label_marks:
        confidence = dict.fromkeys(filterable) if filterable else None
        with _dispatch_span("marks", enabled=kind == "program"):
            ocr_reasons.update(_label_targets(frame, meta, inventory, geometry, raw_limits, ocr, reason, ocr_options,
                                              confidence=confidence))
            if not read_ocr and ocr["status"] == "failed" and any(
                row["source"] == "visual" and not row["name"] for row in inventory
            ):
                ocr_reasons.add("ocr_failed")
        if confidence is not None:
            unreadable = {row["id"] for row in inventory if row["id"] in filterable and (
                ((score := confidence[row["id"]]) is not None and score < _OCR_READABLE_CONFIDENCE)
                or (browser_complete and not row["name"] and row.get("label_reason") == "ocr_no_text")
            )}
            left_out.extend(row for row in inventory if row["id"] in unreadable)
            inventory = [row for row in inventory if row["id"] not in unreadable]
            mark_count -= len(unreadable)
            retained_marks -= len(unreadable)
    def click_limits(rows):
        ids = {row["id"] for row in rows}
        return {f"{click_refusals[target]}:{target}" for target in ids & click_refusals.keys()} | {
            point_hints[target] for target in ids & point_hints.keys()
        }

    limitations.extend(sorted(click_limits(inventory)))
    if not compact and "structure" in include and "targets" not in include:
        limitations.extend(sorted(click_limits(targets)))
    if tail:
        def label_page(captured, rows, expires_ns):
            nonlocal ocr, reason
            if visual_pending or not any(row["source"] == "visual" for row in rows):
                return click_limits(rows)
            if labels_on_request:
                return {"mark_labels_on_request"} | click_limits(rows)
            options = _ocr_options(captured, ocr_languages, expires_ns)
            with _dispatch_span("marks", enabled=kind == "program"):
                if (ocr["status"] == "omitted" and "labels" in include
                        and callable(getattr(captured, "ocr_blocks", None))):
                    ocr, reason = _ocr(captured, meta, ocr_text, options)
                limitations = _label_targets(captured, meta, rows, geometry, raw_limits, ocr, reason, options,
                                             require_inventory=True)
                if limitations is None:
                    return None
                if reason in _OCR_LIMITATIONS:
                    limitations.add(reason)
                if not read_ocr and ocr["status"] == "failed" and any(
                    row["source"] == "visual" and not row["name"] for row in rows
                ):
                    limitations.add("ocr_failed")
                return limitations | click_limits(rows)

        target_pages.append(CompactTargetPages(tail, limit, label_page))
    if mark_limits is not None:
        if left_out:
            mark_limits["left_out"] = len(left_out)
        if labels_on_request and (retained_marks or left_out):
            mark_limits["labels"] = "on_request"
            ocr_reasons.add("mark_labels_on_request")
        mark_limits["omitted"] += mark_count - retained_marks
        mark_limits["truncated"] |= not mark_limits["scan_complete"] or mark_limits["omitted"] > 0
    if reason in _OCR_LIMITATIONS:
        ocr_reasons.add(reason)
    limitations.extend(sorted(ocr_reasons.difference(limitations)))
    if "structure" not in include:
        limitations.append("structure_omitted")
    elif source == "none":
        limitations.append("structure_unavailable")
    if retained_targets is not None:
        # The marks left out of the reply still resolve on this frame.
        retained_targets.extend([*inventory, *left_out])
    if compact and "targets" not in include:
        inventory = _compact_names(inventory)
    inventory_sha = digest(json_bytes(inventory))
    structure = {"source": "none"}
    if "structure" in include and source != "none":
        structure = {"source": source}
        structure.update({"inventory_sha256": inventory_sha} if compact else {"nodes": list(targets)})
    pending = kind == "browser" and source == "cdp" and not modal and first_paint_pending is True and not targets
    if "targets" not in include and not compact:
        limitations.append("targets_omitted")
    elif pending:
        limitations.append(BROWSER_FIRST_PAINT_PENDING)
    elif not inventory:
        limitations.append("targets_unavailable")
    if visual_pending:
        limitations.append(BROWSER_VISUAL_PENDING)
    actions = {action for target in inventory for action in target["actions"]}
    if windows and window_input and (compact or "targets" in include):
        actions.add("select_window")
        if compact and window_shortcuts:
            actions.add("key_visible")
    actions.update(raster_actions)
    if retained_raster_actions is not None:
        retained_raster_actions.update(raster_actions)
    input_available = input_available or bool(raster_actions) or "select_window" in actions or clipboard_ready
    if not input_available:
        limitations.append("input_unavailable")
    effects = []
    if source == "atspi":
        if "type" in actions:
            effects.append("visible-buffer-insert")
        if "key" in actions:
            effects.append("persisted-program-bytes")
    elif source == "cdp":
        if "type" in actions or any("select" in target and "key" in target["actions"] for target in inventory):
            effects.append("structured-field-value")
        if any(target["editable"] and "click" in target["actions"] for target in inventory):
            effects.append("structured-field-focus")
        if "key" in actions or any(not target["editable"] and "click" in target["actions"]
                                   for target in inventory):
            effects.append("structured-document-change")
    if raster_actions:
        effects.append("program-region-change")
    if "type_visible" in raster_actions and kind in ("program", "browser"):
        if isinstance(text_receiver, str) and text_receiver in TEXT_RECEIVER_EFFECTS:
            effects.append(TEXT_RECEIVER_EFFECTS[text_receiver])
        elif kind == "program" and not focused_edit:
            limitations.append("text_keymap_only")
        else:
            limitations.append("text_receiver_unproved")
        if text_receiver != "multiline":
            limitations.append("literal_tab_unsupported")
        if text_receiver == "single_line":
            limitations.append("multiline_text_unsupported")
    if "select_window" in actions:
        effects.append("program-window-focus")
    if clipboard_ready:
        effects.extend(CLIPBOARD_EFFECTS.values())
    result = {
        "schema": SCHEMA, "session_id": context["session_id"], "observation_id": identity, "context": context,
        # The frame digest is SHA-256 of packed RGB24. The PNG and inventory have separate digests.
        "frame": {"id": meta["frame_id"], "sequence": meta["sequence"], "generation": meta["sequence"],
                  "geometry_epoch": meta["geometry_epoch"], "width": meta["width"], "height": meta["height"],
                  "sha256": meta["sha256"], "coordinate_space": "guest" if kind == "vm" else "surface"},
        "surface": {"kind": kind, "mode": {"browser": "private_profile", "vm": "guest_viewer"}.get(kind, "owned"),
                    "window_id": str(meta["xid"]), "modal": modal},
        "capabilities": {"image": "sha256" in image, "ocr": "ocr" in include and ocr["status"] == "available",
                         "cdp": structure["source"] == "cdp" or any(t["source"] == "cdp" for t in inventory),
                         "atspi": structure["source"] == "atspi" or any(t["source"] == "atspi" for t in inventory),
                         "input": input_available,
                         "actions": sorted(actions),
                         "effects": effects},
        "image": image, "ocr": ocr, "structure": structure, "targets": inventory,
        "inventory_sha256": inventory_sha, "limitations": limitations,
        **ax,
    }
    if windows is not None:
        result["windows"] = windows
    if click_omission_count is not None:
        result["ax_click_targets_omitted"] = click_omission_count
    if coverage is not None:
        result["ax_coverage"] = coverage
    if popups and kind == "program":
        result["program_popups"] = [dict(zip("xywh", box, strict=True)) for box in popups]
    if compact:
        if image_reason:
            result["image_reason"] = image_reason
        if omitted:
            result["targets_omitted"] = omitted
        if mark_limits is not None:
            result["visual_marks"] = mark_limits
        for key in ("image", "ocr", "structure"):
            if key not in include and not (key == "image" and image_reason):
                result.pop(key)
        result["capabilities"]["atspi"] = source == "atspi"
        result["capabilities"]["cdp"] = source == "cdp"
    return result
