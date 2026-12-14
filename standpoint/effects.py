"""Provider-independent evidence for one admitted proposal."""

from dataclasses import dataclass, replace

from contracts.standpoint_l1 import Binding, Frame


_EDIT_LIMIT = 8192
# Every semantic label has an evidence level and the action kinds that can prove it.
_EFFECTS = {
    "structured-field-value": ("edit_verified", {"type", "key"}),
    "visible-buffer-insert": ("edit_verified", {"type"}),
    "visible-buffer-replacement": ("edit_verified", {"type", "key"}),
    "visible-buffer-delete": ("edit_verified", {"key"}),
    "visible-line-break": ("edit_verified", {"type", "key"}),
    "visible-filename-insert": ("edit_verified", {"type"}),
    "visible-filename-replacement": ("edit_verified", {"type"}),
    "visible-filename-delete": ("edit_verified", {"key"}),
    "persisted-program-bytes": ("persistence_verified", {"click", "key"}),
    "persisted-program-copy": ("persistence_verified", {"click", "key"}),
    "committed-form-submit": ("persistence_verified", {"click", "key"}),
    "structured-choice-selection": ("state_changed", {"click", "key"}),
    "structured-choice-expanded": ("state_changed", {"click", "key"}),
    "structured-field-focus": ("state_changed", {"click", "key"}),
    "structured-focus": ("state_changed", {"key"}),
    "visible-buffer-selection": ("state_changed", {"key"}),
    "structured-form-store-check": ("state_changed", {"click", "key"}),
    "caret-position": ("state_changed", {"click", "key"}),
    "structured-filter-list-change": ("state_changed", {"click"}),
    "structured-list-detail": ("state_changed", {"click"}),
    "painted-target-selection": ("state_changed", {"click"}),
    "form-submitted": ("state_changed", {"click", "key"}),
    "structured-document-change": ("state_changed", {"click", "key"}),
    "save-as-dialog-open": ("state_changed", {"key"}),
    "file-chooser-open": ("state_changed", {"click", "key"}),
    "file-chooser-exchange": ("state_changed", {"click", "key"}),
    "file-visible-in-buffer": ("state_changed", {"click", "key"}),
    "visible-file-selection": ("state_changed", {"click"}),
    "visible-filename-selection": ("state_changed", {"key"}),
    "visible-control-focus": ("state_changed", {"click"}),
}
_GOAL_STATES = {"not_evaluated", "unmet", "verified", "unverified"}


def edited_value(before, selection, text):
    if (not all(isinstance(value, str) and len(value) <= _EDIT_LIMIT for value in (before, text))
            or not isinstance(selection, tuple) or len(selection) != 2
            or not all(type(offset) is int for offset in selection)):
        return None
    start, end = selection
    if 0 <= start <= end <= len(before) and len(before) - (end - start) + len(text) <= _EDIT_LIMIT:
        return before[:start] + text + before[end:]
    return None


def exact_edit(before, after, selection, text):
    """Verify a complete bounded value using a proved pre-action caret or selection."""
    return isinstance(after, str) and after != before and after == edited_value(before, selection, text)


def delivery_evidence(terminal, *, joined=False, attempted=True):
    terminal = terminal or {}
    status = terminal.get("status")
    count = terminal.get("dispatch_count")
    if type(count) is not int or count not in (0, 1):
        count = None
    if terminal.get("reason") == "intent_without_terminal":
        count = None
    if not attempted or status in ("refused", "settled") and count == 0:
        result = {"status": "not_sent", "dispatch_count": 0}
    elif joined and status == "settled" and count == 1:
        result = {"status": "delivered", "dispatch_count": 1}
    else:
        result = {"status": "unknown", "dispatch_count": count}
    if status in {"settled", "refused", "unknown"}:
        result["native_terminal"] = status
    if isinstance(terminal.get("reason"), str):
        result["reason"] = terminal["reason"]
    return result


@dataclass(frozen=True)
class _EffectProof:
    """An independently computed effect of one grounded action on joined frames."""

    kind: str
    action: str
    target: str
    before_frame: str
    after_frame: str

    def level(self):
        effect = _EFFECTS.get(self.kind)
        if (effect and self.action in effect[1] and self.target
                and self.before_frame and self.after_frame and self.before_frame != self.after_frame):
            return effect[0]
        return None


def verification_result(proposal_id, observation_id, delivery, *, pending=False, proof=None,
                        goal="not_evaluated", already_satisfied=False, region_changed=False):
    """Project delivery, independent effect, and explicit goal into the wire result."""
    if goal not in _GOAL_STATES:
        goal = "unverified"
    levels = ["delivered"] if delivery["status"] == "delivered" else []
    if levels and region_changed:
        levels.append("region_changed")
    level = proof.level() if isinstance(proof, _EffectProof) else None
    effect = {}
    if pending:
        status, effect_status = "pending", "pending"
    elif level and delivery["status"] == "delivered":
        status, effect_status = "settled", "verified"
        effect.update(kind=proof.kind, before_frame=proof.before_frame, after_frame=proof.after_frame)
        levels.append(level)
    elif delivery["status"] == "not_sent":
        status = "already_satisfied" if already_satisfied else "refused"
        effect_status = "not_applicable"
    else:
        status, effect_status = "unknown", "unverified"
    if goal == "verified" and status in {"settled", "already_satisfied"}:
        levels.append("goal_verified")
    elif goal == "verified":
        goal = "unverified"
    return {"proposal_id": proposal_id, "observation_id": observation_id, "status": status,
            "delivery": delivery, "effect": {"status": effect_status, **effect},
            "goal": {"status": goal}, "evidence_levels": levels}


def box_in_bounds(box, width, height):
    if not isinstance(box, (tuple, list)) or len(box) != 4 or any(type(v) is not int for v in box):
        return False
    x, y, w, h = box
    return x >= 0 and y >= 0 and 0 < w <= width - x and 0 < h <= height - y


@dataclass(frozen=True)
class TextSample:
    """A complete visible value with frame-bound control and focus evidence.

    The adapter supplies the stable document identity and frame-relative control box.
    Selection offsets are character offsets in the sampled value.
    """

    publication: Binding
    frame: Frame
    document: str
    control: str
    geometry: tuple
    value: str | None
    focused: bool
    selection: tuple[int, int] | None = None



def text_effect(before, after, text, *, field=False):
    """Classify exact insertion or replacement on the same live control."""
    old, new = before.publication, after.publication
    base = before.frame.binding
    if (not all(isinstance(value, str) and value for value in (before.document, before.control))
            or before.focused is not True or after.focused is not True
            or (before.document, before.control, before.geometry) != (after.document, after.control, after.geometry)
            or before.frame.binding != after.frame.binding or before.frame.frame_id == after.frame.frame_id
            or not before.frame.seq < after.frame.seq
            or (old.generation, new.generation) != (before.frame.seq, after.frame.seq)
            or new.control_epoch != old.control_epoch + 1
            or base != replace(old, generation=base.generation, control_epoch=base.control_epoch)
            or replace(new, generation=old.generation, control_epoch=old.control_epoch) != old
            or not exact_edit(before.value, after.value, before.selection, text)):
        return None
    start, end = before.selection
    if field:
        return "structured-field-value"
    return "visible-buffer-insert" if start == end else "visible-buffer-replacement"
