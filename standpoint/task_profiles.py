"""Surface configuration and completion predicates derived from task text."""

from dataclasses import dataclass
from hashlib import sha256
import re

from contracts.standpoint_l1 import Binding, Frame, WireError
from tools import check_pins


TASK_PROFILES = "contracts/task-profiles-l5.json"
_QUOTE = r"""“([^”\n]+)”|"([^"\n]+)"|‘([^’\n]+)’|'([^'\n]+)'|`([^`\n]+)`"""
_QUOTED = re.compile(_QUOTE)
_SLOT = r"\x00"
_OPEN = r"(?:open|view|inspect|show|display|read)"
_SEPARATOR = r"(?:,\s*(?:then\s+)?|\s+(?:and|then)\s+)"
_DIRECTIONS = {"beside": "beside", "next to": "beside", "left of": "left of", "right of": "right of",
               "above": "above", "over": "above", "below": "below", "under": "below"}
_PATTERN = r"(solid|striped|dotted|ringed|outline|outlined|blank)"
_TILE = r"(?:tile|cell|square|block)"


def _plain(text):
    return " ".join(text.strip().split())


def _quoted(text):
    return tuple(next(value for value in match.groups() if value is not None)
                 for match in _QUOTED.finditer(text))


@dataclass(frozen=True)
class Intent:
    kind: str
    values: tuple[str, ...]
    labels: tuple[str, ...] = ()
    ordinal: int | None = None
    own_line: bool = True
    final_newline: bool | None = None
    source: str | None = None

    @classmethod
    def from_text(cls, kind, text):
        if "\x00" in text:
            raise WireError("task contains a reserved character")
        text = text.strip().rstrip(".!").strip()
        values = _quoted(text)
        prose = _QUOTED.sub("\x00", text).casefold()
        if (all(value.strip() for value in values)
                and not re.search(r"\x00\s+or\s+|\s+or\s+\x00", prose)):
            result = cls._program_intent(text, prose, values) if kind == "program" else (
                cls._browser_intent(text, prose, values) if kind == "browser" else None)
            if result is not None:
                return result
        raise WireError("task does not specify a supported, verifiable effect")

    @classmethod
    def _program_intent(cls, text, prose, values):
        ordinal_match = re.search(
            r"\b(first|second)\s+(?:of\s+(?:the\s+)?two\b|(?:file|note|document)\s+in\s+the\s+list\b)", prose)
        ordinal = {"first": 0, "second": 1}[ordinal_match[1]] if ordinal_match else None
        filenames = re.findall(r"(?<![\w.-])[a-zA-Z0-9][a-zA-Z0-9_-]*[.]txt\b", _QUOTED.sub("", text))
        source = filenames[0] if len(filenames) == 1 else None
        if len(filenames) > 1 or (source is not None and ordinal is not None):
            return None
        if re.search(r"\b(?:third|fourth|last|another|other)\s+(?:of\s+|file|note|document)", prose):
            return None
        if (len(values) == 1 and re.search(r"\b(?:append|add|put|insert)\s+" + _SLOT, prose)
                and (re.search(r"\bappend\s+" + _SLOT, prose)
                     or ordinal is not None or re.search(r"\b(?:end|bottom|new line|own line)\b", prose))
                and re.search(r"\b(?:save|write)\b", prose)):
            if re.search(r"\b(?:delete|remove|replace|overwrite|rename|duplicate|move|truncate)\b", prose):
                return None
            no_newline = bool(re.search(r"\b(?:without|no) (?:a )?(?:final |trailing )?(?:new ?line|line break)\b", prose))
            own_line = bool(re.search(r"\b(?:on|as) (?:a |its )?(?:new|own|separate) line\b", prose))
            return cls("append", values, ordinal=ordinal, own_line=own_line,
                       final_newline=False if no_newline else None, source=source)
        if ordinal is not None:
            return None
        if (len(values) == 2 and re.match(r"(?:correct|replace|change|fix|substitute|swap)\b", prose)
                and re.search(_SLOT + r"\s+(?:with|to(?: read)?|into|for)\s+" + _SLOT, prose)):
            if prose.startswith("substitute ") and re.search(_SLOT + r"\s+for\s+" + _SLOT, prose):
                values = values[::-1]
            return cls("replace", values, source=source)
        if (len(values) == 1 and re.match(r"(?:replace|change|set|rename|update|rewrite)\b", prose)
                and re.search(r"\b(?:heading|title|header|first[ -]line)\b[^\x00]*" + _SLOT, prose)):
            return cls("heading", values, source=source)
        copy = re.fullmatch(r"(?:save(?:\s+(?:a copy\b.*?)?)?|make\s+a\s+copy\b.*?|"
                            r"duplicate\b.*?|write\s+a\s+copy)\s+"
                            r"(?:as|under the name|to)\s+(?:" + _SLOT + r"|([\w.-]+))"
                            r"(?:\s*(?:,\s*|and\s+)(?:preserve|keep|retain) the original)?", prose)
        if copy and len(values) <= 1:
            filename = values[0] if values else re.search(r"([\w.-]+)(?:\s*(?:,\s*|and\s+)"
                       r"(?:preserve|keep|retain) the original)?$", text, re.I)[1]
            if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*[.]txt", filename):
                return cls("copy", (filename,))
        return None

    @classmethod
    def _browser_intent(cls, text, prose, values):
        tile = re.fullmatch(r"(?:on the canvas,?\s+)?(?:select|choose|pick|click|highlight)\s+(?:the\s+)?"
                            + _PATTERN + r"\s+" + _TILE
                            + r"\s+(?:(?:immediately|directly|just)\s+)?(?:to the\s+)?("
                            + "|".join(_DIRECTIONS) + r")\s+(?:the\s+)?" + _PATTERN
                            + r"\s+" + _TILE + r"(?:\s+on (?:a|the) canvas(?:-only page)?)?", prose)
        if tile:
            return cls("tile", (tile[1], _DIRECTIONS[tile[2]], tile[3]))
        route = r"from\s+(.+?)\s+(?:to|into)\s+(.+?)(?:\s+using\b[^\x00]*)?$"
        move = re.match(r"(?:move|transfer|relocate|shift|drag)\s+(.+?)\s+" + route, text, re.I)
        move_control = re.fullmatch(r"use\b[^\x00]+" + _SLOT + r"\s+to\s+move\s+it\s+"
                                    r"from\s+" + _SLOT + r"\s+(?:to|into)\s+" + _SLOT, prose)
        if move_control and len(values) == 3:
            return cls("move", tuple(map(_plain, values)))
        if move and len(values) <= 3:
            parts = tuple(_plain(_quoted(part)[0] if _QUOTED.fullmatch(part.strip()) else part)
                          for part in move.groups())
            if (not any(re.search(r"\bor\b", _QUOTED.sub("", part), re.I) for part in move.groups())
                    and sum(bool(_quoted(part)) for part in move.groups()) == len(values)):
                return cls("move", parts)
        if re.match(r"(?:submit|send|file|register)\b", prose):
            if named := re.fullmatch(r"(?:submit|send|file|register)\s+[^\x00]+?\s+with\s+(.+)", text, re.I):
                labels = re.split(r"\s*(?:,\s*(?:and\s+)?|\s+and\s+)\s*",
                                  _QUOTED.sub("\x00", named[1]))
                if all(re.fullmatch(r"[^\x00]+?\s*[:=]?\s*\x00", label) for label in labels):
                    labels = tuple(_plain(label[:-1].strip().rstrip(":=")) for label in labels)
                    if len(labels) == len(values) and len({label.casefold() for label in labels}) == len(labels):
                        return cls("submit", values, labels)
            if positional := re.fullmatch(r"(?:submit|send|file|register)\s+(.+?)\s+on (?:the|a) .+? form", text, re.I):
                parts = re.split(r",\s*(?:and\s+)?|\s+and\s+", _QUOTED.sub("\x00", positional[1]))
                parts[-1] = re.sub(r"^(?:the )|\s+slot$", "", parts[-1], flags=re.I)
                if len(parts) >= 2 and all(part.strip() and ("\x00" not in part or part.strip() == "\x00")
                                           for part in parts):
                    quoted = iter(values)
                    fields = tuple(next(quoted) if part.strip() == "\x00" else _plain(part) for part in parts)
                    return cls("submit", fields)
            return None
        for pattern, kind in (
            (r"(?:filter (?:to|by)|limit(?: results)? to|turn on|enable|check|apply)\s+(.+?)", "filter"),
            (r"(?:search(?:\s+[^\x00]+?\s+for)?|look up|find|query)\s+(" + _SLOT + r")", "search"),
        ):
            match = re.fullmatch(pattern + _SEPARATOR + _OPEN + r"\s+(.+)", prose)
            if not match:
                continue
            if kind == "search":
                target = match[2]
                if len(values) == 1 and re.fullmatch(r"(?:its|the matching) (?:record|entry|result|item)", target):
                    return cls(kind, (values[0], values[0]))
                if len(values) == 2 and re.fullmatch(
                        r"(?:(?:the\s+)?(?:record|entry|result|item)\s+(?:(?:titled|called|named)\s+)?)?"
                        + _SLOT, target):
                    return cls(kind, values)
            elif len(values) == 2 and match[1] == "\x00" and re.fullmatch(
                    r"(?:(?:the\s+)?(?:record|entry|result|item)\s+)?" + _SLOT
                    + r"(?:\s+from the filtered results)?", match[2]):
                return cls(kind, values)
            elif not values:
                parts = re.fullmatch(pattern + _SEPARATOR + _OPEN + r"\s+(?:the\s+)?"
                                     r"(.+?)(?:\s+from the filtered results)?", text, re.I)
                if parts and not re.search(r"\bor\b", text, re.I):
                    return cls(kind, tuple(map(_plain, parts.groups())))
        return None

    def program_files(self, baseline, order, opened):
        if self.ordinal is not None:
            if len(order) != 2 or opened != order[self.ordinal]:
                return None
        if self.source is not None and self.source != opened:
            return None
        original = baseline.get(opened)
        if original is None:
            return None
        requested = self.values[0].encode("utf-8")
        files = dict(baseline)
        if self.kind == "copy":
            destination = self.values[0]
            if destination in baseline:
                return None
            files[destination] = original
        elif self.kind == "append":
            separator = b"\n" if self.own_line and original and not original.endswith(b"\n") else b""
            newline = original.endswith(b"\n") if self.final_newline is None else self.final_newline
            files[opened] = original + separator + requested + (b"\n" if newline else b"")
        elif self.kind == "replace":
            if original.count(requested) != 1:
                return None
            files[opened] = original.replace(requested, self.values[1].encode("utf-8"), 1)
        elif self.kind == "heading":
            heading, separator, body = original.partition(b"\n")
            if not heading:
                return None
            files[opened] = requested + separator + body
        return files if files != baseline else None


@dataclass(frozen=True)
class ProgramSnapshot:
    publication: Binding
    frame: Frame
    exchange: tuple[int, int]
    files: tuple[tuple[str, bytes], ...]

    def digests(self):
        return {name: sha256(data).hexdigest() for name, data in self.files}


@dataclass(frozen=True)
class TaskProfile:
    settings: dict
    entry: str | None
    filename: str | None
    seeds: tuple[str, ...]
    run_id: str
    intent: Intent


def load_profile(profiles, request):
    path = check_pins.contained_file(profiles.root, TASK_PROFILES)
    data = check_pins.read_json(path)
    if (data["schema"] != "standpoint.l5-task-profiles/v2"
            or set(data) != {"schema", "profiles"}
            or set(data["profiles"]) != {"browser", "program"}):
        raise WireError("invalid L5 surface configuration")
    row = profiles.stimulus(request.task)
    seeds = tuple(row.get("seed_files", ()))
    filename = row.get("open_on_start")
    if request.profile.kind == "program" and (not seeds or filename is not None and filename not in seeds):
        raise WireError("declared program seed is unavailable")
    return TaskProfile(data["profiles"][request.profile.kind], row.get("entry"),
                       filename, seeds,
                       request.run_id, Intent.from_text(request.profile.kind, request.task))

