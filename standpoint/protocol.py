"""Closed Standpoint control contracts shared by raw control and MCP."""

from copy import deepcopy
from dataclasses import dataclass
from functools import cached_property
import json
import math
from pathlib import Path
import re


class InvalidRequest(ValueError):
    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


class _Contracts:
    """Resolve the shipped input schemas locally and inline them for MCP clients."""

    def __init__(self):
        contracts = Path(__file__).resolve().parents[1] / "contracts"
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
            definition = self.documents[target]["$defs"][fragment]
            siblings = {key: item for key, item in value.items() if key != "$ref"}
            return self.resolve(definition, target) | self.resolve(siblings, document)
        return {key: self.resolve(item, document) for key, item in value.items()}


_CONTRACTS = _Contracts()
_DEFS = _CONTRACTS.documents["control-v2.schema.json"]["$defs"]
_ENVELOPE = _CONTRACTS.resolve(_DEFS["Envelope"])
REQUEST = _ENVELOPE["properties"]["schema"]["const"]
REPLY = _DEFS["Reply"]["properties"]["schema"]["const"]
WAIT_VERIFY = "standpoint.wait_verify"
_PRINCIPAL = ("caller", "agent_instance")


def _matches(value, schema):
    """Validate the JSON Schema vocabulary used by the closed input contracts."""
    if "oneOf" in schema:
        return sum(_matches(value, branch) for branch in schema["oneOf"]) == 1
    if "const" in schema:
        return value == schema["const"]
    if "enum" in schema:
        return value in schema["enum"]
    match schema["type"]:
        case "object":
            if not isinstance(value, dict):
                return False
            properties = schema.get("properties", {})
            return (value.keys() >= set(schema.get("required", ()))
                    and (schema.get("additionalProperties", True) or value.keys() <= properties.keys())
                    and all(_matches(value[key], properties[key]) for key in value.keys() & properties.keys()))
        case "array":
            if not isinstance(value, list) or not schema["minItems"] <= len(value) <= schema["maxItems"]:
                return False
            prefix = schema.get("prefixItems", ())
            return (all(_matches(item, prefix[index] if index < len(prefix) else schema["items"])
                        for index, item in enumerate(value))
                    and (not schema.get("uniqueItems") or len(value) == len(set(value))))
        case "string":
            return (isinstance(value, str) and schema.get("minLength", 0) <= len(value)
                    and len(value) <= schema.get("maxLength", math.inf)
                    and ("pattern" not in schema or re.search(schema["pattern"], value) is not None))
        case "integer":
            # Keep the integer-token requirement of the existing wire and Rust receiver.
            return type(value) is int and schema["minimum"] <= value <= schema.get("maximum", math.inf)
        case "number":
            return (type(value) in (int, float) and schema["minimum"] <= value <= schema["maximum"])
        case "boolean":
            return type(value) is bool
        case "null":
            return value is None
        case kind:
            raise ValueError(f"unsupported input schema type {kind}")


def _canonical_op(name):
    return WAIT_VERIFY if name == "standpoint.wait.verify" else name


@dataclass(frozen=True)
class _Operation:
    description: str
    request_id: dict
    context: dict
    args: dict

    @cached_property
    def input_schema(self):
        props = {"request_id": self.request_id, "dry_run": _ENVELOPE["properties"]["dry_run"]}
        props.update((key, spec) for key, spec in self.context["properties"].items() if key not in _PRINCIPAL)
        props.update(self.args["properties"])
        return {"type": "object", "additionalProperties": False, "properties": props,
                "required": ["request_id", "dry_run", *self.context["required"], *self.args["required"]]}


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


def _validate_arguments(context, args):
    # JSON Schema cannot compare fields, sum UTF-8 byte lengths or add region extents.
    launch = args.get("launch")
    if launch and launch["kind"] == "program":
        try:
            length = sum(len(arg.encode()) + 1 for arg in launch["argv"])
        except UnicodeError:
            raise InvalidRequest(-32602) from None
        if length > 8192:
            raise InvalidRequest(-32602)
    if decision := args.get("decision"):
        if decision["observation"] != context["observation_id"]:
            raise InvalidRequest(-32602)
        if region := decision["expectation"]["region"]:
            if region["x"] + region["w"] > 65535 or region["y"] + region["h"] > 65535:
                raise InvalidRequest(-32602)


class OperationRegistry:
    def __init__(self, handlers, *, provisioned=False):
        definitions = _PROVISIONED if provisioned else _DYNAMIC
        self._operations = {op: spec for op, spec in definitions.items() if callable(handlers.get(op))}
        self._tools = {op.replace(".", "_"): op for op in self._operations}

    def manifest(self):
        return {"tools": [
            {"name": name, "description": self._operations[op].description,
             "inputSchema": deepcopy(self._operations[op].input_schema)}
            for name, op in self._tools.items()
        ]}

    def from_raw(self, verb, envelope, identity):
        op = envelope.get("op") if isinstance(envelope, dict) else None
        if not isinstance(op, str) or not isinstance(verb, str):
            raise InvalidRequest(-32602)
        canonical = _canonical_op(op)
        if _canonical_op(verb) != canonical or canonical not in self._operations:
            raise InvalidRequest(-32601)
        return self._normalize(canonical, envelope, identity)

    def from_mcp(self, tool, params, identity):
        if not isinstance(tool, str):
            raise InvalidRequest(-32602)
        if tool not in self._tools:
            raise InvalidRequest(-32601)
        op = self._tools[tool]
        spec = self._operations[op]
        if not isinstance(params, dict) or not params.keys() <= spec.input_schema["properties"].keys():
            raise InvalidRequest(-32602)
        context = {key: params[key] for key in spec.context["properties"].keys() & params.keys()}
        args = {key: params[key] for key in spec.args["properties"].keys() & params.keys()}
        envelope = dict(schema=REQUEST, op=op, context=context, args=args,
                        request_id=params.get("request_id"), dry_run=params.get("dry_run"))
        return self._normalize(op, envelope, identity)

    def _normalize(self, op, envelope, identity):
        spec = self._operations[op]
        if not _matches(envelope, _ENVELOPE):
            raise InvalidRequest(-32602)
        context, args = envelope["context"], envelope["args"]
        if (not _matches(envelope["request_id"], spec.request_id)
                or not _matches(context, spec.context) or not _matches(args, spec.args)):
            raise InvalidRequest(-32602)
        principal = {key: getattr(identity, key, None) for key in _PRINCIPAL}
        if (principal["caller"] not in ("agent", "operator")
                or not isinstance(principal["agent_instance"], str) or not principal["agent_instance"]
                or any(context[key] != principal[key] for key in context.keys() & principal.keys())):
            raise InvalidRequest(-32602)
        _validate_arguments(context, args)
        return envelope | {"op": op, "context": context | principal}
