"""Digest, JSON and containment helpers for the product and its planner contract."""
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re


ROOT = Path(__file__).resolve().parents[1]
ACTION_SCHEMA = "contracts/cu_action.schema.json"
ACTION_SCHEMA_SHA256 = "52948ac097dffa74cccdfabbd477d39d43b622bd60f2a02b501469f89f799203"


class PinError(ValueError):
    """Missing or inconsistent release evidence."""


def require(condition, reason):
    if not condition:
        raise PinError(reason)


def digest(value, digits=64):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{digits}}}", value) is not None


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, f"duplicate JSON key {key}")
        value[key] = item
    return value


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_object)


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def contained_file(root, relative):
    require(isinstance(relative, str), "artifact path is absent")
    path = PurePosixPath(relative)
    require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == relative,
            f"invalid artifact path {relative}")
    require(relative != ".", "empty artifact path")
    candidate = root.joinpath(*path.parts)
    require(candidate == candidate.resolve() and candidate.is_file(),
            f"artifact is absent or symlinked {relative}")
    return candidate


def identity_digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def finite_number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def planner_output_schema(root):
    schema = contained_file(root, ACTION_SCHEMA)
    require(file_digest(schema) == ACTION_SCHEMA_SHA256, "planner action schema changed")
