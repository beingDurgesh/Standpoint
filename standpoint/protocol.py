"""Closed Standpoint control contracts shared by raw control and MCP."""

from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
from functools import cached_property
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from unicodedata import normalize


# A message says what is accepted in more words than the expected of its data.
_PLAIN = {
    "live observation context": "the top-level context string of a new standpoint_observe reply",
    "action offered by this observation": "a kind that capabilities.actions of this observation lists",
    "coordinate inside the frame": "integer from 0 and below the frame's width for x or height for y",
    "region inside the frame": "a region whose x + w and y + h fit the frame's width and height",
    "region within the coordinate limit": "x + w and y + h of at most 65535",
    "region where the change is expected": "object with x, y, w and h around the place that should change",
    "Use type_visible with an observed exact-text-multiline receiver for literal tabs":
        "text without tabs; type_visible takes them in an exact-text-multiline receiver",
    "key name or shortcut matching the proposal schema":
        "one character or key name, after any of ctrl+, alt+, shift+ and super+, "
        "like a, Return, ctrl+space, shift+F10 or ctrl+shift+Left",
    "projection from the issuing view": "cursor alone, without include, ocr_languages, container or page",
    'include ["text"] alone': 'include ["text"] without it',
    'include ["text"]': 'include ["text"] with it',
    "nested or flat session binding": "context alone, or the flat session fields without context",
    "opaque context with a minimal action": "context and action, without decision or session fields",
    "current observation ID": "the same ID as observation_id",
    "omit reserved field": "no value, because the field is reserved",
}


class InvalidRequest(ValueError):
    def __init__(self, code: int, path="", reason="invalid", expected="valid arguments", next_action="correct_field",
                 *, accepts=None, **detail):
        super().__init__(code)
        self.code = code
        self.accepts, self.also = accepts or _PLAIN.get(expected, expected), ()
        self.data = dict(path=path or "/", reason=reason, expected=expected, next_action=next_action)
        self.data.update((key, value) for key, value in detail.items() if value is not None)


class _Contracts:
    """Resolve the shipped input schemas locally and inline them for MCP clients."""

    def __init__(self):
        contracts = Path(__file__).resolve().parents[1] / "contracts"
        tool_map = (contracts / "tool-map.v1.json").read_bytes()
        self.tool_map = json.loads(tool_map)
        if "authoring" in self.tool_map:
            from runpy import run_path

            compiler = run_path(str(contracts.parent / "tools/tool_map.py"))
            tool_map = compiler["compile_map"](tool_map)
            self.tool_map = json.loads(tool_map)
        self.tool_map_sha256 = sha256(tool_map).hexdigest()
        self.documents = {
            name: json.loads((contracts / name).read_bytes())
            for name in ("control-v2.schema.json", "launch-v1.schema.json", "decision-v1.schema.json")
        }

    def resolve(self, value, document="control-v2.schema.json"):
        if isinstance(value, list):
            return [self.resolve(item, document) for item in value]
        if not isinstance(value, dict):
            return value
        if "$ref" in value:
            file, fragment = value["$ref"].split("#/$defs/")
            target = file or document
            definition = self.documents[target]["$defs"]
            for part in fragment.split("/"):
                definition = definition[int(part)] if isinstance(definition, list) else definition[part]
            siblings = {key: item for key, item in value.items() if key != "$ref"}
            return self.resolve(definition, target) | self.resolve(siblings, document)
        return {key: self.resolve(item, document) for key, item in value.items()}


_CONTRACTS = _Contracts()
_DEFS = _CONTRACTS.documents["control-v2.schema.json"]["$defs"]
_ENVELOPE = _CONTRACTS.resolve(_DEFS["Envelope"])
_PROGRAM_ACCESSIBILITY = _CONTRACTS.resolve({"$ref": "launch-v1.schema.json#/$defs/ProgramAccessibility"})
REQUEST = _ENVELOPE["properties"]["schema"]["const"]
REPLY = _DEFS["Reply"]["properties"]["schema"]["const"]
WAIT_VERIFY = "standpoint.wait_verify"
RUN = "standpoint.run"
RUN_TOOL = "standpoint_run"
_CAPABILITIES = "standpoint.capabilities"
_PROPOSE = "standpoint.propose"
_CLOSE = "standpoint.session.close"
_MINIMAL = _CONTRACTS.resolve(_DEFS["MinimalProposal"])
_OWNED_MINIMAL = _CONTRACTS.resolve(_DEFS["OwnedMinimalProposal"])
CLIPBOARD_ACTIONS = frozenset(_CONTRACTS.documents["decision-v1.schema.json"]["$defs"]["ClipboardKind"]["enum"])
_CLIPBOARD_KEYS = {"ctrl+c": "copy", "ctrl+v": "paste"}
_GUEST_CLICK = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/MinimalGuestClick"})
_ALIASES = {alias: op for op, row in _CONTRACTS.tool_map["operations"].items() for alias in row["aliases"]}
_RISK_ALIASES = {
    "observar": "observe", "leer": "read", "preparar": "prepare",
    "enviar": "send", "publicar": "publish", "destructivo": "destructive",
}
_PRINCIPAL = ("caller", "agent_instance")
# The resident reads a request header of 16 KiB. The rest of the header needs less than 2 KiB.
_TYPED_BYTES = _CONTRACTS.documents["decision-v1.schema.json"]["$defs"]["OwnedText"]["maxLength"]
_TYPE_TEXT = _CONTRACTS.resolve({"$ref": "decision-v1.schema.json#/$defs/TypeText"})
_BROWSER_FIELD = "browser-field"
_SESSION_FIELDS = _DEFS["Session"]["properties"].keys()

# BEGIN GENERATED RUN INPUT SCHEMA
RUN_INPUT = json.loads(r'''{
    "$schema":"https://json-schema.org/draft/2020-12/schema",
    "type":"object",
    "description":"At most 8192 UTF-8 bytes. The server computes plan_digest and atomically claims the scoped run ID before spending the observation. Foreign and missing rejoin keys both yield unknown_run. Each input must have room for the selected route under both run and step deadlines.",
    "oneOf":[{"$ref":"#/$defs/Execute"},{"$ref":"#/$defs/Rejoin"}],
    "$defs":{
        "Execute":{"type":"object","additionalProperties":false,"required":["schema","mode","context","run_id","evidence_policy","timeout_ms"],"oneOf":[{"required":["steps"]},{"required":["skill"]}],"properties":{"schema":{"const":"standpoint.run.req/v1"},"mode":{"const":"execute"},"context":{"$ref":"#/$defs/Token"},"run_id":{"$ref":"#/$defs/Id"},"evidence_policy":{"$ref":"#/$defs/Token"},"timeout_ms":{"type":"integer","minimum":1,"maximum":30000},"return":{"enum":["token","compact"],"default":"token"},"steps":{"type":"array","minItems":1,"maxItems":16,"items":{"$ref":"#/$defs/Step"}},"skill":{"$ref":"#/$defs/Skill"},"chain":{"$ref":"#/$defs/Chain"},"settlement":{"description":"Reserved. Admission returns unsupported.","const":"overlapped"},"max_in_flight":{"description":"Reserved. Admission returns unsupported.","type":"integer","minimum":2,"maximum":4}}},
        "Token":{"type":"string","minLength":1},
        "Id":{"type":"string","pattern":"^[A-Za-z0-9._-]{1,128}(?![\\s\\S])"},
        "Step":{"oneOf":[{"$ref":"#/$defs/Input"},{"$ref":"#/$defs/Read"}]},
        "Input":{"type":"object","additionalProperties":false,"required":["action","target","expect","timeout_ms"],"properties":{"action":{"$ref":"#/$defs/Action"},"target":{"$ref":"#/$defs/Locator"},"expect":{"$ref":"#/$defs/Expect"},"precondition":{"$ref":"#/$defs/Predicate"},"wait_until":{"oneOf":[{"$ref":"#/$defs/WaitUntil"},{"$ref":"#/$defs/PageWait"}]},"timeout_ms":{"$ref":"#/$defs/StepTimeout"},"independent":{"type":"boolean","default":false}},"if":{"properties":{"expect":{"properties":{"kind":{"const":"delivery"}}}}},"then":{"properties":{"wait_until":{"oneOf":[{"$ref":"#/$defs/Predicate"},{"$ref":"#/$defs/PageWait"}]}}},"else":{"properties":{"wait_until":{"$ref":"#/$defs/WaitUntil"}}},"oneOf":[{"properties":{"action":{"properties":{"kind":{"const":"click"}}},"target":{"properties":{"kind":{"enum":["id","relation"]}}},"expect":{"properties":{"kind":{"const":"delivery"}}}}},{"properties":{"action":{"properties":{"kind":{"enum":["click_at","right_click","scroll","type","key","hold"]}}},"target":{"properties":{"kind":{"enum":["point","match"]}}},"expect":{"properties":{"kind":{"const":"region"}}}}},{"properties":{"action":{"properties":{"kind":{"enum":["click","key"]}}},"target":{"properties":{"kind":{"enum":["id","relation"]}}},"expect":{"properties":{"kind":{"enum":["state","document"]}}}}},{"properties":{"action":{"properties":{"kind":{"const":"type"}}},"target":{"properties":{"kind":{"enum":["id","relation","session"]}}},"expect":{"properties":{"kind":{"const":"value"}}}}},{"properties":{"action":{"properties":{"kind":{"const":"key"}}},"target":{"properties":{"kind":{"const":"session"}}},"expect":{"properties":{"kind":{"const":"state"}}}}}]},
        "Action":{"oneOf":[{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"enum":["click","click_at","right_click"]}}},{"type":"object","additionalProperties":false,"required":["kind","text"],"properties":{"kind":{"const":"type"},"text":{"description":"maxLength counts code points. Native admission also limits text to 1024 UTF-8 bytes. Newline is the only allowed control character.","type":"string","minLength":1,"maxLength":1024,"pattern":"^[^\\u0000-\\u0009\\u000b-\\u001f\\u007f-\\u009f]+(?![\\s\\S])"}}},{"type":"object","additionalProperties":false,"required":["kind","keysym"],"properties":{"kind":{"const":"key"},"keysym":{"type":"string","pattern":"^[^\\u0000-\\u001f\\u007f-\\u009f]+(?![\\s\\S])"}}},{"description":"The schema bounds each axis and excludes zero motion. Native admission also requires abs(dx) + abs(dy) <= 16.","type":"object","additionalProperties":false,"required":["kind","dx","dy"],"properties":{"kind":{"const":"scroll"},"dx":{"type":"integer","minimum":-16,"maximum":16},"dy":{"type":"integer","minimum":-16,"maximum":16}},"not":{"properties":{"dx":{"const":0},"dy":{"const":0}}}},{"description":"Starts at the target, with by or path.","type":"object","additionalProperties":false,"required":["kind","ms"],"properties":{"kind":{"const":"hold"},"ms":{"$ref":"#/$defs/HoldMs"},"keys":{"type":"array","maxItems":4,"items":{"$ref":"#/$defs/HoldKey"}},"button":{"$ref":"#/$defs/HoldButton"},"by":{"type":"object","additionalProperties":false,"required":["dx","dy"],"properties":{"dx":{"type":"integer","minimum":-4096,"maximum":4096},"dy":{"type":"integer","minimum":-4096,"maximum":4096},"ms":{"$ref":"#/$defs/HoldMs"}}},"path":{"type":"array","minItems":1,"maxItems":16,"items":{"$ref":"#/$defs/HoldPoint"}},"taps":{"type":"array","maxItems":2,"items":{"type":"object","additionalProperties":false,"required":["at"],"properties":{"key":{"$ref":"#/$defs/HoldKey"},"button":{"$ref":"#/$defs/HoldButton"},"at":{"type":"integer","minimum":0,"maximum":1999},"ms":{"$ref":"#/$defs/HoldMs"}}}}}}]},
        "HoldMs":{"type":"integer","minimum":1,"maximum":2000},
        "HoldKey":{"type":"string","minLength":1,"maxLength":16},
        "HoldButton":{"enum":["left","middle","right"]},
        "HoldPoint":{"type":"object","additionalProperties":false,"required":["x","y"],"properties":{"x":{"type":"integer","minimum":0,"maximum":65535},"y":{"type":"integer","minimum":0,"maximum":65535}}},
        "Locator":{"oneOf":[{"type":"object","additionalProperties":false,"required":["kind","id"],"properties":{"kind":{"const":"id"},"id":{"$ref":"#/$defs/Id"}}},{"type":"object","additionalProperties":false,"required":["kind","x","y"],"properties":{"kind":{"const":"point"},"x":{"$ref":"#/$defs/U32"},"y":{"$ref":"#/$defs/U32"}}},{"description":"Reference pixels come only from the native context frame. Require a unique live match, with offset inside ref and await_ms within the step.","type":"object","additionalProperties":false,"required":["kind","ref","search","offset","await_ms"],"properties":{"kind":{"const":"match"},"ref":{"type":"object","additionalProperties":false,"required":["box"],"properties":{"box":{"$ref":"#/$defs/Box"}}},"search":{"$ref":"#/$defs/Box"},"offset":{"type":"object","additionalProperties":false,"required":["x","y"],"properties":{"x":{"$ref":"#/$defs/U32"},"y":{"$ref":"#/$defs/U32"}}},"await_ms":{"$ref":"#/$defs/StepTimeout"}}},{"type":"object","additionalProperties":false,"required":["kind","relation"],"properties":{"kind":{"const":"relation"},"relation":{"$ref":"#/$defs/Relation"}}},{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"const":"session"}}}]},
        "U32":{"type":"integer","minimum":0,"maximum":4294967295},
        "Box":{"type":"object","additionalProperties":false,"required":["x","y","w","h"],"properties":{"x":{"$ref":"#/$defs/U32"},"y":{"$ref":"#/$defs/U32"},"w":{"$ref":"#/$defs/U32","minimum":1},"h":{"$ref":"#/$defs/U32","minimum":1}}},
        "StepTimeout":{"type":"integer","minimum":1,"maximum":15000,"description":"Native admission rejects steps longer than the run timeout and inputs below the selected route's advertised min_room_ms."},
        "Relation":{"oneOf":[{"type":"object","additionalProperties":false,"required":["kind","anchor","role","name"],"properties":{"kind":{"const":"child"},"anchor":{"$ref":"#/$defs/Anchor"},"role":{"$ref":"#/$defs/Token"},"name":{"type":"string"}}},{"type":"object","additionalProperties":false,"required":["kind","anchor"],"properties":{"kind":{"enum":["controlled_by","labelled_by","focus_successor"]},"anchor":{"$ref":"#/$defs/Anchor"}}}]},
        "Anchor":{"description":"An issued context ID or the index of an earlier successful step.","oneOf":[{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"$ref":"#/$defs/Id"}}},{"type":"object","additionalProperties":false,"required":["step"],"properties":{"step":{"$ref":"#/$defs/Index"}}}]},
        "Index":{"type":"integer","minimum":0,"maximum":15},
        "Expect":{"description":"Select the proof route. The server derives value and region evidence. Unsupported combinations fail with unsupported_expectation. delivery asks for no proof: it clicks a Browser button, link or other control that is not a text field, and the step is always UNPROVED. The Run stops there unless the step's wait_until, unmet before the click, is met after it in the same document.","oneOf":[{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"enum":["state","value","document","delivery"]}}},{"type":"object","additionalProperties":false,"required":["kind","box"],"properties":{"kind":{"const":"region"},"box":{"$ref":"#/$defs/Box"}}}]},
        "Predicate":{"oneOf":[{"description":"Digest must have been issued for this box in the bound observation.","type":"object","additionalProperties":false,"required":["kind","box","sha256"],"properties":{"kind":{"const":"region"},"box":{"$ref":"#/$defs/Box"},"sha256":{"$ref":"#/$defs/Digest"}}},{"type":"object","additionalProperties":false,"required":["kind","target","property","equals"],"properties":{"kind":{"const":"node"},"target":{"$ref":"#/$defs/Locator"},"property":{"$ref":"#/$defs/Token"},"equals":{"type":["string","boolean"]}}},{"type":"object","additionalProperties":false,"required":["kind","target","exact"],"properties":{"kind":{"const":"text"},"target":{"$ref":"#/$defs/Locator"},"exact":{"type":"string"}}}]},
        "Digest":{"type":"string","pattern":"^[0-9a-f]{64}(?![\\s\\S])"},
        "WaitUntil":{"oneOf":[{"$ref":"#/$defs/Predicate"},{"description":"Require an event after the watermark and a live non-event predicate.","type":"object","additionalProperties":false,"required":["kind","source","type","scope","state"],"properties":{"kind":{"const":"event"},"source":{"$ref":"#/$defs/Token"},"type":{"$ref":"#/$defs/Token"},"scope":{"$ref":"#/$defs/Token"},"state":{"$ref":"#/$defs/Predicate"}}}]},
        "PageWait":{"description":"Browser wait steps, and clicks that expect delivery. The container is the nearest log, feed, main, dialog, tabpanel, complementary, navigation or vertically scrolling pane around the issued control, else the page. It survives redraws. Stops: wait_unmet, ambiguous_target, container_lost, rotated_document. After wait_unmet, observe and send the same wait again, with the same container ID even when that control left the view. It keeps its first baseline until input is sent.","oneOf":[{"description":"One new visible match by exact accessible role and name. Native admission limits the name to 180 bytes as compact UTF-8 JSON. A match that was there when the wait began never counts.","type":"object","additionalProperties":false,"required":["kind","container","role","name"],"properties":{"kind":{"const":"appears"},"container":{"$ref":"#/$defs/IssuedControl"},"role":{"type":"string","pattern":"^[A-Za-z0-9]{1,32}(?![\\s\\S])"},"name":{"type":"string","maxLength":120,"pattern":"^(?=.*\\S)[^\\u0000-\\u001f\\u007f-\\u009f]+(?![\\s\\S])"}}},{"description":"The container's text differs from the start of the wait and then stays the same for for_ms, at most the step's timeout_ms.","type":"object","additionalProperties":false,"required":["kind","container","for_ms"],"properties":{"kind":{"const":"text_stable"},"container":{"$ref":"#/$defs/IssuedControl"},"for_ms":{"$ref":"#/$defs/StepTimeout"}}}]},
        "IssuedControl":{"type":"object","additionalProperties":false,"required":["kind","id"],"properties":{"kind":{"const":"id"},"id":{"$ref":"#/$defs/Id"}}},
        "Read":{"description":"Assert samples once. A successful wait or assert yields PASSED.","type":"object","additionalProperties":false,"required":["action","wait_until","timeout_ms"],"properties":{"action":{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"enum":["wait","assert"]}}},"wait_until":{"oneOf":[{"$ref":"#/$defs/WaitUntil"},{"$ref":"#/$defs/PageWait"}]},"timeout_ms":{"$ref":"#/$defs/StepTimeout"}},"if":{"properties":{"wait_until":{"$ref":"#/$defs/PageWait"}}},"then":{"properties":{"action":{"properties":{"kind":{"const":"wait"}}}}}},
        "Skill":{"description":"Reserved for signed templates. Admission returns unsupported.","type":"object","additionalProperties":false,"required":["id","sha256","params"],"properties":{"id":{"$ref":"#/$defs/Id"},"sha256":{"$ref":"#/$defs/Digest"},"params":{"type":"object","additionalProperties":false,"patternProperties":{"^[A-Za-z0-9._-]{1,128}(?![\\s\\S])":{"type":["boolean","integer","string"]}}}}},
        "Chain":{"description":"Reserved for the predecessor run and expected prefix. Admission returns unsupported.","type":"object","additionalProperties":false,"required":["run_id","verified_prefix"],"properties":{"run_id":{"$ref":"#/$defs/Id"},"verified_prefix":{"$ref":"#/$defs/Prefix"}}},
        "Prefix":{"type":"integer","minimum":0,"maximum":16},
        "Rejoin":{"description":"Read the committed prefix under the original authenticated binding. No replay or new authority.","type":"object","additionalProperties":false,"required":["schema","mode","run_id"],"properties":{"schema":{"const":"standpoint.run.req/v1"},"mode":{"const":"rejoin"},"run_id":{"$ref":"#/$defs/Id"}}}
    }
}''')
# END GENERATED RUN INPUT SCHEMA


@dataclass(frozen=True)
class RunOperation:
    """The MCP-only request has its own schema, outside the control-v2 envelope."""

    description: str
    input_schema: dict
    capabilities: dict


def negotiated_run(witness, revision):
    """Join the installed map, peer branch and build before publishing the D variant."""
    from tools.check_pins import digest

    if (not isinstance(witness, dict) or not digest(revision, 40)
            or witness.get("build_revision") != revision
            or witness.get("tool_map_sha256") != _CONTRACTS.tool_map_sha256):
        return None
    row = _CONTRACTS.tool_map["operations"].get(RUN)
    if (not isinstance(row, dict) or row.get("mcp_name") != RUN_TOOL or row.get("lane_profiles") != ["D"]
            or not isinstance(row.get("variants"), list) or len(row["variants"]) != 1):
        return None
    variant = row["variants"][0]
    if (not isinstance(variant, dict) or variant.get("profiles") != ["D"]
            or not isinstance(variant.get("description"), str) or not variant["description"]):
        return None
    if sha256(_schema_key(RUN_INPUT).encode()).hexdigest() != variant.get("input_sha256"):
        return None
    caps = witness.get("capabilities")
    if not isinstance(caps, dict):
        return None
    fields = RUN_INPUT["$defs"]["Execute"]["properties"]
    rooms = caps.get("min_room_ms")
    limits = ("max_request_bytes", "max_reply_bytes", "max_receipt_bytes", "max_steps")
    if (caps.get("request") != fields["schema"]["const"] or caps.get("reply") != "standpoint.run.reply/v1"
            or not isinstance(caps.get("evidence_policy"), str) or not caps["evidence_policy"]
            or any(type(caps.get(key)) is not int or caps[key] <= 0 for key in limits)
            or caps["max_steps"] != fields["steps"]["maxItems"]
            or not isinstance(rooms, dict) or not rooms or rooms.keys() - {"atspi", "cdp", "visual"}
            or any(type(ms) is not int or ms <= 0 for ms in rooms.values())):
        return None
    return RunOperation(variant["description"], RUN_INPUT, deepcopy(caps))


def validate_run(params):
    """Validate the public binding fields before passing the plan to the native codec."""
    if not isinstance(params, dict):
        raise InvalidRequest(-32602, "/arguments", "type", "object")
    if "skill" in params and "steps" in params:
        raise InvalidRequest(-32602, "/skill", "skill_with_steps", "steps", accepts="steps without skill")
    for field in ("skill", "chain", "settlement", "max_in_flight"):
        if field in params:
            raise InvalidRequest(-32602, f"/{field}", "unsupported", "omit reserved field")
    definitions = RUN_INPUT["$defs"]
    validate(params, {"type": "object", "required": ["mode"], "properties": {"mode": {"enum": ["execute", "rejoin"]}}})
    schema = definitions[params["mode"].capitalize()]
    # Native admission validates step variants, UTF-8 limits and contextual predicates.
    properties = {name: definitions[spec["$ref"].split("/")[-1]] if "$ref" in spec else spec
                  for name, spec in schema["properties"].items()}
    if "steps" in properties:
        properties["steps"] = {key: value for key, value in properties["steps"].items() if key != "items"}
    validate(params, {"type": "object", "additionalProperties": False, "properties": properties,
                      "required": schema["required"] + (["steps"] if params["mode"] == "execute" else [])})


def _expected(schema):
    if "const" in schema:
        return str(schema["const"])
    if "enum" in schema:
        return " | ".join(schema["enum"])
    if "oneOf" in schema:
        return " | ".join(dict.fromkeys(_expected(branch) for branch in schema["oneOf"]))
    return "JSON null" if schema["type"] == "null" else schema["type"]


def _accepts(schema):
    """Say every bound of a schema value, so that a corrected one is right at once."""
    if "oneOf" in schema:
        for name in ("kind", "mode"):
            groups = [_branch_literals(branch, name) for branch in schema["oneOf"]]
            values = dict.fromkeys(str(value) for group in groups for value in group)
            if all(groups) and len(values) > 1:
                return f"object with {name} " + " | ".join(values)
        return " or ".join(dict.fromkeys(map(_accepts, schema["oneOf"])))
    kind = schema.get("type")
    if _literal_values(schema) or kind in ("null", "boolean"):
        return _expected(schema)
    if kind in ("integer", "number"):
        low, high = schema.get("minimum"), schema.get("maximum")
        return f"{kind} from {low} to {high}" if high is not None else f"{kind} of at least {low}"
    if kind == "object":
        return "object with " + (", ".join(schema.get("required", ())) or "no required field")
    if kind == "array":
        return f"array of {schema.get('minItems', 0)} to {schema.get('maxItems')} " + (
            "different values" if schema.get("uniqueItems") else "values")
    size = f" of {schema.get('minLength', 0)} to {schema['maxLength']} characters" if "maxLength" in schema else ""
    pattern = schema.get("pattern", "").replace(r"(?![\s\S])", "$")
    return f"string{size}" + (f" matching {pattern}" if 0 < len(pattern) <= 60 else "")


_JSON_TYPES = {type(None): "null", bool: "boolean", int: "number", float: "number", str: "string",
               list: "array", dict: "object"}


def _types(schema):
    if "oneOf" in schema:
        return {name for branch in schema["oneOf"] for name in _types(branch)}
    literals = {_JSON_TYPES[type(value)] for value in _literal_values(schema)}
    return literals or {"number" if schema["type"] == "integer" else schema["type"]}


def _received(value, schema):
    """Name a wrong JSON type. Only a quoted JSON literal is repeated from the request."""
    name = _JSON_TYPES.get(type(value))
    if name in _types(schema):
        return None
    return f'string "{value}"' if value in ("null", "true", "false") else name


def _field_names(schema):
    nodes = schema.values() if isinstance(schema, dict) else schema if isinstance(schema, list) else ()
    own = schema.get("properties", ()) if isinstance(schema, dict) else ()
    return frozenset(own).union(*map(_field_names, nodes))


# Field names that the schemas own. A refusal can name them, and only counts any other name.
_VOCABULARY = _field_names([_CONTRACTS.documents, RUN_INPUT])
_MESSAGE_LIMIT = 300


def _describe(value, accepts):
    """Say what arrived by type and size. Only a number sent where a number belongs is repeated."""
    match value:
        case bool():
            return str(value).lower()
        case int() | float():
            numeric = accepts.startswith(("integer", "number")) and abs(value) < 10 ** 6
            return f"number {value}" if numeric else "number"
        case str():
            return f"string of {len(value)} characters"
        case list():
            return f"array of {len(value)} items"
        case dict():
            return f"object of {len(value)} fields"
    return "null"


def _send_instead(form, arguments):
    """Say the corrected call by its schema words and numbers, and point at the caller's own strings."""
    tool, call = form["tool"], form["arguments"]
    if tool == "standpoint_session_list":
        return f"call {tool} to find the live session, then observe it"
    if "action" not in call:
        return (f"call {tool} with this session's binding, control_epoch {call['control_epoch']} and authority_epoch "
                f"{call['authority_epoch']}, then use the top-level context of its reply")
    decision = arguments.get("decision")
    sent = (decision if isinstance(decision, dict) else arguments).get("action")
    sent = {name: value for name, value in sent.items() if name in _VOCABULARY} if isinstance(sent, dict) else {}
    words = []
    for key, value in sorted(call["action"].items(), key=lambda item: item[0] != "kind"):
        if key == "kind" or not isinstance(value, str):
            words.append(f"{key} {json.dumps(value, separators=(',', ':'))}")
        elif value == " ":
            words.append(f'{key} " "')
        else:
            origin = next((name for name in (key, *sent) if name != "kind" and sent.get(name) == value), key)
            words.append(f"the same {key}" if origin == key else f"your {origin} as {key}")
    context = "the same" if arguments.get("context") == call["context"] else "that observe reply's top-level"
    return f"send {tool} with only request_id, dry_run, {context} context and action: " + ", ".join(words)


def _sentence(subject, text, accepts, step):
    """Keep every message inside the limit: shorten what is accepted, then leave it out, and last shorten the step."""
    room = _MESSAGE_LIMIT - len(text) - len(step) - len("; .")
    if len(accepts) > room:
        accepts = accepts[:max(0, room - 1)].rpartition(" ")[0]
        text, accepts = (text, accepts + "…") if accepts else (f"{subject} is refused", "")
    sentence = f"{text}{accepts}; {step}"
    if len(sentence) >= _MESSAGE_LIMIT:
        sentence = sentence[:_MESSAGE_LIMIT - 2]
        sentence = (sentence.rpartition(" ")[0] or sentence) + "…"
    return sentence + "."


def refusal_message(error, params, tools=None):
    """Build one sentence from a refusal's data: the field, what arrived, what is accepted and the next step."""
    data, params = error.data, params if isinstance(params, dict) else {}
    arguments = params["arguments"] if isinstance(params.get("arguments"), dict) else {}

    def find(path):
        value, *parts = arguments if path[1:].split("/")[0] in arguments else params, *filter(None, path.split("/"))
        for part in parts:
            try:
                value = value[int(part) if isinstance(value, list) else part]
            except (KeyError, IndexError, TypeError, ValueError):
                return None, False
        return value, True

    def name(path):
        return re.sub(r"\.(\d+)", r"[\1]", path.strip("/").replace("/", ".")) or "the call"

    path, reason, accepts = data["path"], data["reason"], error.accepts
    if path == "/context" and accepts.startswith("string"):
        accepts = _PLAIN["live observation context"]
    value, present = (arguments, True) if path == "/" else find(path)
    received = data.get("received", "")
    # A bare type name says less than the value's own size.
    arrived = received if " " in received else _describe(value, accepts) if present else ""
    step = "correct it and send the call again"
    if reason == "required":
        text, step = f"{name(path)} is missing; it takes ", "add it and send the call again"
    elif reason == "unexpected_property":
        extra = value.keys() - set(accepts.split(" | ")) if isinstance(value, dict) else set()
        known = sorted(extra & (_VOCABULARY | _field_names(tools)))
        unknown = [f"{len(extra) - len(known)} unknown to it"] if len(extra) > len(known) else []
        text = f"{name(path)} does not take {', '.join(known[:6] + unknown)}; it takes only "
        step = "remove the rest and send the call again"
    elif reason == "mixed_forms":
        text, step = f"{name(path)} does not go with the other fields; accepted is ", "send one form"
    else:
        text = f"{name(path)} got {arrived}, but accepted is " if arrived else f"{name(path)} is refused; accepted is "
    if "send_instead" in data:
        step = _send_instead(data["send_instead"], arguments)
    elif data["next_action"] == "observe_again":
        step = "call standpoint_observe and use the context and IDs of its reply"
    elif path[1:] in _SESSION_FIELDS:
        step = "copy all six session fields from the context or next_context object of the last result, and send the call again"
    if "retry_after_ms" in data:
        step = f"wait {data['retry_after_ms']} ms, then {step}"
    for other in error.also if "also" in data else ():
        takes = " takes only" if other.data["reason"] == "unexpected_property" else ":"
        more = f"; also {name(other.data['path'])}{takes} {other.accepts}"
        if len(f"{text}{accepts}{more}; {step}.") <= _MESSAGE_LIMIT:
            accepts += more
    return _sentence(name(path), text, accepts, step)


def _branch_literals(branch, field):
    """The literals that every form of a branch accepts in a field, or none if a form leaves it open."""
    if "oneOf" in branch and "properties" not in branch:
        groups = [_branch_literals(form, field) for form in branch["oneOf"]]
        return list(dict.fromkeys(value for group in groups for value in group)) if all(groups) else []
    return _literal_values(branch.get("properties", {}).get(field, {}))


def _violation(value, schema, path):
    """Yield schema-owned paths and constraints without quoting submitted values."""
    if "oneOf" in schema:
        branches = schema["oneOf"]
        modes = [_branch_literals(branch, "mode") for branch in branches]
        names = [mode for group in modes for mode in group]
        if isinstance(value, dict) and all(modes) and len(set(names)) == len(names):
            # A browser profile's mode selects one form: report that form's errors, not its neighbour's.
            mode = value.get("mode")
            match = next((branch for branch, group in zip(branches, modes) if mode in group), None)
            if match is None:
                absent = "mode" not in value
                yield InvalidRequest(-32602, path + "/mode", "required" if absent else "invalid", " | ".join(names),
                                     received=None if absent else _received(mode, {"enum": names}))
            else:
                yield from _violation(value, match, path)
            return
        # A kind discriminator may name each branch by const or by enum; the literals must be disjoint strings.
        groups = [_literal_values(branch.get("properties", {}).get("kind", {})) for branch in branches]
        kinds = [kind for group in groups for kind in group]
        if (isinstance(value, dict) and all(groups) and all(isinstance(kind, str) for kind in kinds)
                and len(set(kinds)) == len(kinds)):
            kind = value.get("kind")
            match = next((branch for branch, group in zip(branches, groups)
                          if isinstance(kind, str) and kind in group), None)
            if match is None:
                absent = "kind" not in value
                yield InvalidRequest(-32602, path + "/kind", "required" if absent else "invalid", " | ".join(kinds),
                                     received=None if absent else _received(kind, {"enum": kinds}))
                return
            errors = list(_violation(value, match, path))
            if errors and path and errors[0].data["path"] == path and any(len(group) > 1 for group in groups):
                # An enum-named branch is one projection of a wider object: report the object, not the branch.
                errors = [InvalidRequest(-32602, path, "invalid", _expected(schema))]
            yield from errors
            return
        alternatives = [list(_violation(value, branch, path)) for branch in branches]
        matches = alternatives.count([])
        if matches == 1:
            return
        if not matches and any(errors[0].data["path"].startswith(path + "/") for errors in alternatives):
            # Among equally deep forms, describe the one that needs the fewest corrections.
            yield from max(alternatives, key=lambda errors: (errors[0].data["path"].count("/"), -len(errors)))
        elif value == "null" and not matches and "string" in _types(schema) and {"type": "null"} in branches:
            # A quoted null in a slot that also takes a literal still means JSON null.
            yield from alternatives[branches.index({"type": "null"})]
        else:
            yield InvalidRequest(-32602, path, "invalid", _expected(schema), accepts=_accepts(schema),
                                 received=_received(value, schema))
        return
    if "const" in schema:
        valid = value == schema["const"]
    elif "enum" in schema:
        valid = value in schema["enum"]
    else:
        match schema["type"]:
            case "object":
                if not isinstance(value, dict):
                    yield InvalidRequest(-32602, path, "type", "object", received=_received(value, schema))
                    return
                properties = schema.get("properties", {})
                for key in schema.get("required", ()):
                    if key not in value:
                        action = "complete_point" if key in {"x", "y"} else "correct_field"
                        yield InvalidRequest(-32602, f"{path}/{key}", "required", _expected(properties[key]), action,
                                             accepts=_accepts(properties[key]))
                if not schema.get("additionalProperties", True) and value.keys() - properties.keys():
                    yield InvalidRequest(-32602, path, "unexpected_property", " | ".join(properties) or "empty object")
                for key, spec in properties.items():
                    if key in value:
                        yield from _violation(value[key], spec, f"{path}/{key}")
                return
            case "array":
                valid = (isinstance(value, list) and schema.get("minItems", 0) <= len(value)
                         <= schema.get("maxItems", math.inf))
                if valid:
                    prefix = schema.get("prefixItems", ())
                    for index, item in enumerate(value):
                        spec = prefix[index] if index < len(prefix) else schema.get("items")
                        if spec is not None:
                            for error in _violation(item, spec, f"{path}/{index}"):
                                valid = False
                                yield error
                    if not valid:
                        return
                    valid = not schema.get("uniqueItems") or all(
                        item not in value[:index] for index, item in enumerate(value))
            case "string":
                if isinstance(value, str):
                    try:
                        value.encode("utf-8")
                    except UnicodeError:
                        yield InvalidRequest(-32602, path, "invalid_utf8", "UTF-8 string")
                        return
                valid = (isinstance(value, str) and schema.get("minLength", 0) <= len(value)
                         <= schema.get("maxLength", math.inf)
                         and ("pattern" not in schema or re.search(schema["pattern"], value) is not None))
                if (isinstance(value, str) and path.endswith("/action/text") and schema.get("maxLength") == _TYPED_BYTES
                        and len(json.dumps(value, ensure_ascii=False).encode("utf-8")) - 2 > _TYPED_BYTES):
                    yield InvalidRequest(-32602, path, "byte_limit",
                                         f"at most {_TYPED_BYTES} UTF-8 bytes as JSON, the rest in another action")
                    return
                if not valid and isinstance(value, str) and path.endswith("/action/keysym"):
                    yield (InvalidRequest(-32602, path, "pattern", "key name or shortcut matching the proposal schema",
                                          pattern=schema["pattern"]) if value else
                           InvalidRequest(-32602, path, "min_length", "nonempty key name"))
                    return
                if not valid and isinstance(value, str) and path.endswith("/profile/name"):
                    yield InvalidRequest(-32602, path, "pattern", "1 to 64 ASCII letters, digits, dots, underscores "
                                         "or hyphens, starting with a letter or digit", pattern=schema["pattern"])
                    return
            case "integer":
                # Preserve the integer-token requirement of the native wire.
                valid = type(value) is int and schema.get("minimum", -math.inf) <= value <= schema.get("maximum", math.inf)
            case "number":
                valid = type(value) in (int, float) and schema["minimum"] <= value <= schema["maximum"]
            case "boolean":
                valid = type(value) is bool
            case "null":
                valid = value is None
            case kind:
                raise ValueError(f"unsupported input schema type {kind}")
    if not valid:
        yield InvalidRequest(-32602, path, "invalid", _expected(schema), accepts=_accepts(schema),
                             received=_received(value, schema))


def validate(value, schema, path=""):
    # The schemas bound every array and object, so they also bound this list.
    if errors := list(_violation(value, schema, path)):
        first, *rest = errors
        if rest:
            first.also = rest
            first.data["also"] = [{key: item for key, item in error.data.items() if key != "next_action"}
                                  for error in rest]
        raise first


def program_ax_state(witness):
    """Validate the native readiness fields before allowing them to describe a reply."""
    if "ax_readiness" not in witness:
        return {}
    state = witness["ax_readiness"]
    result = {"ax_readiness": state}
    if state in ("pending", "unavailable") and "reason" in witness:
        result["reason"] = witness["reason"]
    if state == "pending" and "next_action" in witness:
        result["next_action"] = witness["next_action"]
    try:
        validate(result, _PROGRAM_ACCESSIBILITY)
    except InvalidRequest:
        return {"ax_readiness": "unavailable", "reason": "ax_witness_unavailable"}
    return result


def visual_text(text, path):
    text = normalize("NFC", text)
    if len(text.encode("utf-8")) > 1024:
        raise InvalidRequest(-32602, path, "byte_limit", "at most 1024 UTF-8 bytes after NFC normalization")
    return text


def _browser_text(action):
    """Whether only a Browser field takes this text. Any other lane refuses the receiver that names one."""
    return action["kind"] == "type" and next(_violation(action["text"], _TYPE_TEXT, ""), None) is not None


def _canonical_op(name):
    return _ALIASES.get(name, name)


def _declared(op, profile):
    row = _CONTRACTS.tool_map["operations"][op]
    variant, = (variant for variant in row["variants"] if profile in variant["profiles"])
    return row["mcp_name"], variant["description"]


def endpoint_tools():
    tools = {}
    for op, schema in _CONTRACTS.resolve(_DEFS["EndpointTools"]["properties"]).items():
        name, description = _declared(op, "E")
        tools[name] = dict(name=name, description=description, inputSchema=schema)
    return tools


def remedy(code):
    return _CONTRACTS.tool_map["remedies"].get(code)


def _schema_key(schema):
    return json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_OBJECT_FIELDS = {"type", "properties", "required", "additionalProperties"}


def _literal_values(schema):
    return schema["enum"] if "enum" in schema else [schema["const"]] if "const" in schema else []


def _kind_forms(schema, kind):
    """Yield the closed object forms that a kind selects, through nested alternatives."""
    for form in schema.get("oneOf", (schema,)):
        if "oneOf" in form:
            yield from _kind_forms(form, kind)
        elif kind in _literal_values(form["properties"]["kind"]):
            yield form


def _null_slots(value, forms):
    """Read an absent member or the word "null" as JSON null where the schema leaves no other meaning."""
    # A submitted value selects among the forms of one kind, a point or a mark.
    forms = [form for form in forms
             if not any(spec.get("type") == "null" and value.get(key) not in (None, "null")
                        for key, spec in form["properties"].items())] or forms
    if not forms:
        return value
    slots = {}
    for form in forms:
        for key, spec in form["properties"].items():
            # The receiver of a type action is null or the literal of a Browser field.
            slots.setdefault(key, set()).update(option.get("type") for option in spec.get("oneOf", (spec,)))
    result = {key: item for key, item in value.items() if item is not None or key in slots}
    for key, types in slots.items():
        if "null" in types and (key not in value or value[key] == "null" and "string" not in types):
            result[key] = None
    return result


def _merge_kinds(branches):
    """Combine alternatives whose only difference is a required kind constant."""
    branches = list(branches)
    groups = {}
    for branch in branches:
        kind = branch.get("properties", {}).get("kind", {})
        if "kind" not in branch.get("required", ()) or set(kind) != {"const"}:
            continue
        rest = branch | {"properties": {k: v for k, v in branch["properties"].items() if k != "kind"}}
        groups.setdefault(_schema_key(rest), []).append(branch)
    replacements = {}
    skipped = set()
    for group in groups.values():
        kinds = [branch["properties"]["kind"]["const"] for branch in group]
        if len(kinds) > 1 and len(set(kinds)) == len(kinds):
            first = group[0]
            replacements[id(first)] = first | {"properties": first["properties"] | {"kind": {"enum": kinds}}}
            skipped.update(map(id, group[1:]))
    return [replacements.get(id(branch), branch) for branch in branches if id(branch) not in skipped]


def _distinct_objects(left, right):
    required_left, required_right = set(left.get("required", ())), set(right.get("required", ()))
    props_left, props_right = left["properties"], right["properties"]
    if required_left - props_right.keys() and required_right - props_left.keys():
        return True
    for field in required_left & required_right:
        a, b = props_left[field], props_right[field]
        values, other = _literal_values(a), _literal_values(b)
        if values and other and all(value not in other for value in values):
            return True
    return False


def _covers(outer, inner):
    if outer == inner:
        return True
    return (set(outer) == {"enum"} and set(inner) in ({"const"}, {"enum"})
            and all(value in outer["enum"] for value in _literal_values(inner)))


def _share_object_fields(schema, branches):
    """Move common fields outside a union of closed object forms."""
    if (schema.keys() - (_OBJECT_FIELDS | {"oneOf"}) or schema.get("type", "object") != "object"
            or not all(branch.keys() <= _OBJECT_FIELDS and branch.get("type") == "object"
                       and branch.get("additionalProperties") is False and "properties" in branch
                       for branch in branches)):
        return schema
    if not all(_distinct_objects(left, right) for i, left in enumerate(branches) for right in branches[i + 1:]):
        return schema

    fields = [branch["properties"] for branch in branches]
    required = set.intersection(*(set(branch.get("required", ())) for branch in branches))
    outer = schema.get("properties", {})
    # The outer union inventory duplicates restrictions already applied by each branch.
    if (set(schema.get("required", ())) - required
            or any(key in field and not _covers(value, field[key]) for key, value in outer.items() for field in fields)
            or (schema.get("additionalProperties") is False and any(field.keys() - outer.keys() for field in fields))):
        return schema

    common = {key: value for key, value in fields[0].items()
              if all(key in field and field[key] == value for field in fields[1:])}
    alternatives = []
    for branch in branches:
        alternative = {"properties": {key: value for key, value in branch["properties"].items() if key not in common}}
        if remaining := set(branch.get("required", ())) - required:
            alternative["required"] = sorted(remaining)
        alternatives.append(alternative)
    result = {"type": "object", "unevaluatedProperties": False, "oneOf": alternatives}
    if common:
        result["properties"] = common
    if required:
        result["required"] = sorted(required)
    return result


def _compact_schema(schema):
    # These are annotations. The concise tool description carries the usage guidance.
    result = {key: value for key, value in schema.items() if key not in {"description", "title"}}
    if result == {"type": "null"}:
        return {"const": None}
    if "oneOf" in result:
        branches = _merge_kinds(result["oneOf"])
        result = _share_object_fields(result | {"oneOf": branches}, branches)
    if "properties" in result:
        result["properties"] = {key: _compact_schema(value) for key, value in result["properties"].items()}
    if "oneOf" in result:
        result["oneOf"] = [_compact_schema(branch) for branch in result["oneOf"]]
    if "items" in result:
        result["items"] = _compact_schema(result["items"])
    if "prefixItems" in result:
        result["prefixItems"] = [_compact_schema(item) for item in result["prefixItems"]]
    return result


def mcp_input_schema(schema):
    """Publish a self-contained schema for one MCP tool."""
    if "$defs" in schema:
        return schema
    schema = _compact_schema(schema)
    counts = Counter()
    definitions, names = {}, {}

    def children(node, visit):
        result = node.copy()
        if "properties" in node:
            result["properties"] = {name: visit(value) for name, value in node["properties"].items()}
        for key in ("oneOf", "prefixItems"):
            if key in node:
                result[key] = [visit(value) for value in node[key]]
        if "items" in node:
            result["items"] = visit(node["items"])
        return result

    def count(node):
        counts[_schema_key(node)] += 1
        return children(node, count)

    def reference(node):
        key = _schema_key(node)
        # A local pointer and its definition cost more than repeating a small schema.
        if (len(key) - 24) * (counts[key] - 1) <= 28:
            return children(node, reference)
        if key not in names:
            name = names[key] = str(len(names))
            definitions[name] = children(node, reference)
        return {"$ref": f"#/$defs/{names[key]}"}

    count(schema)
    result = children(schema, reference)
    if definitions:
        result["$defs"] = definitions
    if '"unevaluatedProperties":false' in _schema_key(schema):
        result["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    return result


@dataclass(frozen=True)
class _Operation:
    description: str
    request_id: dict
    context: dict
    args: dict
    minimal: dict | None = None
    mcp_properties: dict | None = None
    nested_context: bool = False

    @cached_property
    def legacy_schema(self):
        props = {"request_id": self.request_id, "dry_run": _ENVELOPE["properties"]["dry_run"]}
        props.update((key, spec) for key, spec in self.context["properties"].items() if key not in _PRINCIPAL)
        props.update(self.args["properties"])
        props.update(self.mcp_properties or {})
        return {"type": "object", "additionalProperties": False, "properties": props,
                "required": ["request_id", "dry_run", *self.context["required"], *self.args["required"]]}


    @cached_property
    def minimal_schema(self):
        names = ("request_id", "dry_run")
        proposal = deepcopy(self.minimal["properties"])
        legacy_actions = self.args["properties"]["decision"]["properties"]["action"]["oneOf"]
        if any(branch["properties"]["kind"].get("const") == "guest_click" for branch in legacy_actions):
            proposal["action"]["oneOf"].append(_GUEST_CLICK)
        properties = {key: self.legacy_schema["properties"][key] for key in names} | proposal
        return self.minimal | {"properties": properties, "required": [*names, *self.minimal["required"]]}

    @cached_property
    def nested_schema(self):
        legacy = self.legacy_schema
        fields = self.context["properties"]
        properties = {key: value for key, value in legacy["properties"].items() if key not in fields}
        required = [key for key in legacy["required"] if key not in fields]
        context = {"oneOf": [self.context, _MINIMAL["properties"]["context"]]}
        return legacy | {"properties": properties | {"context": context}, "required": [*required, "context"]}

    @cached_property
    def input_schema(self):
        legacy = self.legacy_schema
        if self.nested_context:
            nested = self.nested_schema
            required = [key for key in nested["required"] if key != "context"]
            return {"type": "object", "required": required, "oneOf": [
                form | {"required": [key for key in form["required"] if key not in required]}
                for form in (legacy, nested)
            ]}
        if self.minimal is None:
            return legacy
        # The wire also accepts legacy_schema.
        action = self.minimal_schema["properties"]["action"]
        # Normalize required-field order so the MCP compactor can merge equivalent action shapes.
        forms = [form | {"required": sorted(form["required"])}
                 for branch in action["oneOf"] for form in branch.get("oneOf", (branch,))]
        return self.minimal_schema | {"properties": self.minimal_schema["properties"] | {"action": {"oneOf": forms}}}

    def compact(self, params):
        """Whether a proposal reads as context and action. Only a decision selects the other form."""
        return (self.minimal is not None and isinstance(params, dict)
                and ("decision" not in params or not {"action", "context"}.isdisjoint(params)))

    def plain(self, args):
        """Give a decision's empty members, and a region in the place of the compact form, one spelling."""
        schema = self.args["properties"].get("decision")
        if schema is None or not isinstance(args, dict) or not isinstance(args.get("decision"), dict):
            return args
        decision = _null_slots(args["decision"], [schema])
        for key in ("action", "expectation"):
            if isinstance(value := decision.get(key), dict):
                decision[key] = _null_slots(value, list(_kind_forms(schema["properties"][key], value.get("kind"))))
        action, expected = decision.get("action"), decision.get("expectation")
        if (self.minimal is not None and isinstance(action, dict) and "region" in action
                and any("region" in form["properties"]
                        for form in _kind_forms(self.minimal_schema["properties"]["action"], action.get("kind")))):
            located = {"kind": "changed_region", "region": action["region"]}
            if expected in (located, {"kind": "state_change", "region": None}):
                decision["expectation"] = located
                decision["action"] = {key: value for key, value in action.items() if key != "region"}
        return args | {"decision": decision}


def _operations(profile):
    definition = _DEFS[profile]
    request_id = _CONTRACTS.resolve(definition.get("properties", {}).get(
        "request_id", _ENVELOPE["properties"]["request_id"]))
    operations = {}
    for branch in definition["oneOf"]:
        properties = _CONTRACTS.resolve(branch["properties"])
        name = properties["op"]
        op = name["const"] if "const" in name else name["enum"][0]
        operations[op] = _Operation(branch["description"], request_id, properties["context"], properties["args"])
    return operations


_DYNAMIC = _operations("DynamicRequest")
_PROVISIONED = _operations("ProvisionedRequest")
_EXTERNAL = _operations("ExternalProvisionedRequest")


def _validate_arguments(context, args, *, mcp):
    # JSON Schema cannot relate observations, sum UTF-8 bytes or add region extents.
    base = "" if mcp else "/args"
    launch = args.get("launch")
    if launch and launch["kind"] == "program" and sum(len(arg.encode()) + 1 for arg in launch["argv"]) > 8192:
        raise InvalidRequest(-32602, base + "/launch/argv", "byte_limit", "at most 8192 UTF-8 bytes with terminators")
    if decision := args.get("decision"):
        if decision["observation"] != context["observation_id"]:
            raise InvalidRequest(-32602, base + "/decision/observation", "mismatch", "current observation ID",
                                 "observe_again")
        if region := decision["expectation"]["region"]:
            if region["x"] + region["w"] > 65535 or region["y"] + region["h"] > 65535:
                raise InvalidRequest(-32602, base + "/decision/expectation/region", "out_of_bounds",
                                     "region within the coordinate limit")
        if (decision["action"]["kind"] in CLIPBOARD_ACTIONS
                and decision["expectation"] != {"kind": "state_change", "region": None}):
            raise InvalidRequest(-32602, base + "/decision/expectation", "invalid",
                                 "state_change with no region")


def chord(action):
    """The key of an action as the resident names it: lower case, modifiers in one order."""
    name = (action.get("keysym") or "").lower()
    plus = name == "+" or len(name) > 2 and name.endswith("++")
    held, key = (name[:-2], "plus") if plus else name.rpartition("+")[::2]
    held = ["ctrl" if each == "control" else each for each in held.split("+") if held]
    order = {"ctrl": 0, "alt": 1, "shift": 2, "super": 3}
    # What is no modifier goes last and keeps its place. The resident refuses it.
    held.sort(key=lambda each: order.get(each, len(order)))
    return "+".join([*held, "escape" if key == "esc" else key])


def clipboard_action(action):
    kind = action["kind"]
    if kind == "key":
        return _CLIPBOARD_KEYS.get(chord(action))
    return kind if kind in CLIPBOARD_ACTIONS else None


def _minimal_decision(observation, action):
    if action["kind"] == "hold":
        own = {key: value for key, value in action.items() if key in ("kind", "x", "y", "region")}
        action = own | {"hold": {key: value for key, value in action.items() if key not in own}}
    slots = dict.fromkeys(("x", "y", "keysym", "text", "ms", "element_id", "mark_id")) | action
    region = slots.pop("region", None)
    slots.update(element_id=slots.pop("target", slots["mark_id"]), mark_id=None)
    if _browser_text(action):
        slots["element_id"] = _BROWSER_FIELD
    return dict(schema="cu.action/v1", observation=observation, action=slots, confidence=1, need_reasoning=None,
                expectation={"kind": "changed_region" if region else "state_change", "region": region})


class OperationRegistry:
    def __init__(self, handlers, *, provisioned=False, external_decisions=False, facade=False):
        definitions = _DYNAMIC
        profile = "D"
        if provisioned:
            definitions = _PROVISIONED | (_EXTERNAL if external_decisions else {})
            viewer = "standpoint.window.summon" in handlers or "standpoint.window.dismiss" in handlers
            profile = ("P-viewer" if viewer else "P") if facade or viewer else ("R-program" if external_decisions else "R")
        self._operations, self._tools = {}, {}
        for op, spec in definitions.items():
            if not callable(handlers.get(op)):
                continue
            name, description = _declared(op, profile)
            minimal = None
            if op == _PROPOSE and (not provisioned or facade):
                minimal = _MINIMAL if provisioned else _OWNED_MINIMAL
            extra = {"detail": {"type": "boolean"}} if op == _CAPABILITIES else None
            self._operations[op] = _Operation(description, spec.request_id, spec.context, spec.args, minimal, extra,
                                              nested_context=op == _CLOSE and not provisioned)
            self._tools[name] = op

    def manifest(self):
        return {"tools": [
            {"name": name, "description": self._operations[op].description,
             "inputSchema": deepcopy(self._operations[op].input_schema)}
            for name, op in self._tools.items()
        ]}

    def from_raw(self, verb, envelope, identity):
        validate(envelope, _ENVELOPE)
        op = _canonical_op(envelope["op"])
        if not isinstance(verb, str) or _canonical_op(verb) != op or op not in self._operations:
            raise InvalidRequest(-32601)
        envelope = envelope | {"args": self._operations[op].plain(envelope["args"])}
        return self._normalize(op, envelope, identity)

    def mcp_operation(self, tool):
        if not isinstance(tool, str):
            raise InvalidRequest(-32602, "/name", "type", "tool name")
        if tool not in self._tools:
            raise InvalidRequest(-32601)
        return self._tools[tool]

    def compact_action(self, params):
        """Spell a proposal as one compact action, or return None if a value has no single place in it."""
        if not isinstance(params.get("decision"), dict):
            return action if isinstance(action := params.get("action"), dict) else None
        decision = self._operations[_PROPOSE].plain(params)["decision"]
        if "action" in params or not isinstance(decision.get("action"), dict):
            return None
        action = {key: value for key, value in decision["action"].items() if value is not None}
        if action.get("kind") == "type" and action.get("element_id") == _BROWSER_FIELD:
            # The compact form of type names no receiver. _minimal_decision adds this one where the text needs it.
            del action["element_id"]
        expected = decision.get("expectation")
        for key, value in (("target" if action.get("kind") == "click" else "mark_id", action.pop("element_id", None)),
                           ("region", expected.get("region") if isinstance(expected, dict) else None)):
            if value is not None and action.setdefault(key, value) != value:
                return None
        return action

    def from_mcp(self, tool, params, identity, *, resolve_context=None):
        op = self.mcp_operation(tool)
        spec = self._operations[op]
        if spec.nested_context and isinstance(params, dict) and "context" in params:
            if params.keys() & spec.context["properties"].keys():
                raise InvalidRequest(-32602, "/context", "mixed_forms", "nested or flat session binding")
            validate(params, spec.nested_schema)
            context_arg = params["context"]
            if isinstance(context_arg, str):
                if resolve_context is None:
                    raise InvalidRequest(-32602, "/context", "invalid_context", "live observation context", "observe_again")
                binding = resolve_context(context_arg, None, identity)
                context_arg = {key: binding[key] for key in spec.context["properties"] if key in binding}
            params = {key: value for key, value in params.items() if key != "context"} | context_arg
        if spec.compact(params):
            if params.keys() & (spec.legacy_schema["properties"].keys() - spec.minimal_schema["properties"].keys()):
                raise InvalidRequest(-32602, "/context", "mixed_forms", "opaque context with a minimal action")
            validate(params, spec.minimal_schema)
            if resolve_context is None:
                raise InvalidRequest(-32602, "/context", "invalid_context", "live observation context", "observe_again")
            flat = resolve_context(params["context"], params["action"], identity)
            params = {key: value for key, value in params.items() if key not in {"context", "action"}} | flat | {
                "decision": _minimal_decision(flat["observation_id"], params["action"])}
        params = spec.plain(params)
        validate(params, spec.legacy_schema)
        context = {key: params[key] for key in spec.context["properties"].keys() & params.keys()}
        arg_names = spec.args["properties"].keys() | (spec.mcp_properties or {}).keys()
        args = {key: params[key] for key in arg_names & params.keys()}
        envelope = dict(schema=REQUEST, op=op, context=context, args=args,
                        request_id=params["request_id"], dry_run=params["dry_run"])
        return self._normalize(op, envelope, identity, mcp=True)

    def _normalize(self, op, envelope, identity, *, mcp=False):
        spec = self._operations[op]
        context, args = envelope["context"], envelope["args"]
        if not mcp:
            validate(envelope, {"type": "object", "properties": {
                "request_id": spec.request_id, "context": spec.context, "args": spec.args}})
        principal = {key: getattr(identity, key, None) for key in _PRINCIPAL}
        if (principal["caller"] not in ("agent", "operator")
                or not isinstance(principal["agent_instance"], str) or not principal["agent_instance"]
                or any(context[key] != principal[key] for key in context.keys() & principal.keys())):
            raise InvalidRequest(-32602, "/context", "invalid_principal", "authenticated transport principal")
        _validate_arguments(context, args, mcp=mcp)
        if (decision := args.get("decision")) and decision["action"]["kind"] == "type_visible":
            action = decision["action"]
            path = "/action/text" if mcp else "/args/decision/action/text"
            args = dict(args, decision=dict(decision, action=dict(action, text=visual_text(action["text"], path))))
        if decision and decision["action"]["element_id"] is None and _browser_text(decision["action"]):
            raise InvalidRequest(-32602, f"{'' if mcp else '/args'}/decision/action/element_id", "invalid",
                                 f"{_BROWSER_FIELD} for text beyond 1024 printable ASCII characters")
        if "risk_ceiling" in args:
            risk = args["risk_ceiling"]
            args = args | {"risk_ceiling": _RISK_ALIASES.get(risk, risk)}
        return envelope | {"op": op, "context": context | principal, "args": args}
