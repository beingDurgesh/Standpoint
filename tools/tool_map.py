"""Validate the facade map and project the checked source surface.

Run with Python and jsonschema (the lab's Draft 2020-12 validator). This
source-only tool never opens a Standpoint session or writes generated docs.
"""

import argparse
import ast
from contextlib import closing, ExitStack
from functools import partial
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "contracts/tool-map.v1.json"
SCHEMA = ROOT / "contracts/tool-map.v1.schema.json"
PROFILES = {"D": "D", "P": "P", "P-viewer": "P", "R": "R", "R-program": "R", "E": "E"}
SELECTORS = PROFILES.keys() | {"CLI"}
VARIANT_FIELDS = (
    "profiles", "schema_refs", "handler", "guards", "prerequisites", "consent", "live_offers",
    "grant_spent", "proof", "remedies", "recovery", "cleanup_owner", "limits", "cost",
    "refusal_tests", "lifecycle", "description", "input_sha256", "branches",
)
OPTIONAL_VARIANT_FIELDS = {"description", "input_sha256", "branches"}
REQUIRED_VARIANT_FIELDS = set(VARIANT_FIELDS) - OPTIONAL_VARIANT_FIELDS
OVERRIDABLE_FIELDS = {"cost", "grant_spent", "lifecycle", "limits"}
PROJECTIONS = ("tools", "capabilities", "map", "runbook", "run-schema")
PROJECTION_DOCS = {"map": "MAP.md", "runbook": "docs/RUNBOOK.md"}
FILE_REFERENCE = re.compile(r"(?P<path>[\w./-]+\.[\w-]+)(?P<location>:[^\s]*)?")
FILE_SUFFIXES = {".py", ".rs", ".md", ".json", ".sh", ".yml", ".lock", ".toml"}
SYMBOL_REFERENCE = re.compile(r"::(?P<symbol>[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)*)")
RUST_NON_CODE = re.compile(
    r"""//[^\n]*|/\*.*?\*/|r(?P<hashes>#+)".*?"(?P=hashes)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])'""",
    re.DOTALL,
)
RUST_ITEM = re.compile(
    r"^(?P<indent> *)(?:pub(?:\([^)]*\))? +)?"
    r"(?:mod +(?P<module>\w+) *\{|impl(?:<[^\n>]*>)? +(?:[^\n{}]+? +for +)?(?P<owner>\w+)[^\n{}]*\{|"
    r"(?:(?:async|unsafe) +)*(?:fn|struct|enum|trait|type|const|static|mod) +(?P<name>\w+))",
    re.MULTILINE,
)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique_fields)


def variant_fields(fields, context):
    if not isinstance(fields, dict):
        raise ValueError(f"{context}: expected variant fields")
    if unknown := fields.keys() - (set(VARIANT_FIELDS) - {"profiles"}):
        raise ValueError(f"{context}: unknown variant fields: {sorted(unknown)}")
    if missing := [key for key, value in fields.items() if value is None]:
        raise ValueError(f"{context}: null variant fields: {missing}")
    return fields


def variant_family(profiles):
    if (not isinstance(profiles, list) or not profiles
            or any(not isinstance(p, str) or p not in SELECTORS for p in profiles)
            or len(set(profiles)) != len(profiles) or ("CLI" in profiles and profiles != ["CLI"])):
        raise ValueError(f"invalid variant profiles: {profiles!r}")
    return " ".join(profiles)


def expand_map(data):
    """Apply defaults, one same-profile template and explicit row fields, in that order."""
    if data.keys() != {"version", "lanes", "operations", "remedies", "deferred", "authoring"}:
        raise ValueError("unexpected normalized tool map fields")
    authoring = data.get("authoring")
    if (not isinstance(authoring, dict) or authoring.keys() != {"defaults", "templates"}
            or not all(isinstance(part, dict) for part in authoring.values())):
        raise ValueError("tool map requires authoring defaults and templates")
    defaults = authoring["defaults"]
    for family, fields in defaults.items():
        variant_family(family.split(" "))
        variant_fields(fields, f"defaults for {family}")
    templates = {}
    for name, template in authoring["templates"].items():
        if (not re.fullmatch(r"[a-z][a-z0-9_-]*", name) or not isinstance(template, dict)
                or "profiles" not in template):
            raise ValueError(f"invalid template: {name}")
        context = f"template {name}"
        templates[name] = (
            variant_family(template["profiles"]),
            variant_fields({key: value for key, value in template.items() if key != "profiles"}, context),
        )

    used_families, used_templates = set(), set()
    operations = {}
    for operation, row in data["operations"].items():
        variants = []
        for variant in row["variants"]:
            family = variant_family(variant.get("profiles"))
            values = {"profiles": variant["profiles"]}
            inherited = defaults.get(family, {})
            if family in defaults:
                used_families.add(family)
            template_fields = {}
            if "template" in variant:
                name = variant["template"]
                if not isinstance(name, str) or name not in templates:
                    raise ValueError(f"{operation}: unknown template {name!r}")
                template_family, template_fields = templates[name]
                if template_family != family:
                    raise ValueError(f"{operation}: template {name} profile conflict: {template_family} / {family}")
                used_templates.add(name)
            explicit = variant_fields(
                {key: value for key, value in variant.items() if key not in {"profiles", "template"}}, operation)
            for layer in (inherited, template_fields, explicit):
                if conflict := ((values.keys() & layer.keys()) - OVERRIDABLE_FIELDS):
                    raise ValueError(f"{operation}: conflicting variant fields: {sorted(conflict)}")
                values.update(layer)
            if unresolved := REQUIRED_VARIANT_FIELDS - values.keys():
                raise ValueError(f"{operation}: unresolved variant fields: {sorted(unresolved)}")
            variants.append({key: values[key] for key in VARIANT_FIELDS if key in values})
        operations[operation] = row | {"variants": variants}
    if unused := templates.keys() - used_templates:
        raise ValueError(f"unused templates: {sorted(unused)}")
    if unused := defaults.keys() - used_families:
        raise ValueError(f"unused defaults: {sorted(unused)}")
    return {key: operations if key == "operations" else value
            for key, value in data.items() if key != "authoring"}


def render_map(data):
    """Render v1 JSON with explicit order, inline scalar arrays and a final newline."""
    def render(value, depth):
        if isinstance(value, dict) and value:
            opening, closing = "{", "}"
            entries = (json.dumps(key, ensure_ascii=False) + ": " + render(item, depth + 1)
                       for key, item in value.items())
        elif isinstance(value, list) and any(isinstance(item, (list, dict)) for item in value):
            opening, closing = "[", "]"
            entries = (render(item, depth + 1) for item in value)
        else:
            return json.dumps(value, ensure_ascii=False, allow_nan=False)
        indent = "  " * depth
        body = ",\n".join(indent + "  " + entry for entry in entries)
        return f"{opening}\n{body}\n{indent}{closing}"

    return (render(data, 0) + "\n").encode("utf-8")


def compile_map(raw):
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if "authoring" in data:
        return render_map(expand_map(data))
    return raw


def load_map_bytes(path=MAP):
    return compile_map(path.read_bytes())


def load_map():
    return json.loads(load_map_bytes())


def schema_digest(schema):
    normalized = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256(normalized.encode()).hexdigest()


def run_input_schema():
    document = read_json(ROOT / "contracts/standpoint-run-v1.schema.json")
    definitions = document["$defs"]
    used = {}

    def collect(node):
        if isinstance(node, dict):
            if "$ref" in node:
                name = node["$ref"].removeprefix("#/$defs/")
                if name not in used:
                    used[name] = definitions[name]
                    collect(used[name])
            for value in node.values():
                collect(value)
        elif isinstance(node, list):
            for value in node:
                collect(value)

    request = definitions["Request"]
    collect(request)
    return {"$schema": document["$schema"], "type": "object", **request, "$defs": used}


def run_schema_projection():
    schema = run_input_schema()
    definitions = schema.pop("$defs")
    dump = partial(json.dumps, ensure_ascii=True, separators=(",", ":"))
    lines = ["# BEGIN GENERATED RUN INPUT SCHEMA", "RUN_INPUT = json.loads(r'''{"]
    lines.extend(f"    {dump(key)}:{dump(value)}," for key, value in schema.items())
    lines.append('    "$defs":{')
    lines.append(",\n".join(f"        {dump(key)}:{dump(value)}" for key, value in definitions.items()))
    lines.extend(("    }", "}''')", "# END GENERATED RUN INPUT SCHEMA"))
    return "\n".join(lines)


def schema_reference(ref, parents=()):
    """Verify local schema pointers and the reachable reference graph."""
    path, _, pointer = ref.partition("#")
    key = path, pointer
    if key in parents:
        raise ValueError(f"cyclic schema reference: {ref}")
    node = read_json(ROOT / path)
    for token in pointer.removeprefix("/").split("/") if pointer else ():
        token = token.replace("~1", "/").replace("~0", "~")
        node = node[int(token)] if isinstance(node, list) else node[token]

    def visit(value):
        if isinstance(value, dict):
            if "$ref" in value:
                reference = value["$ref"]
                if not re.fullmatch(r"(?:[\w.-]+\.json(?:#/[\w./~$-]+)?|#/[\w./~$-]+)", reference):
                    raise ValueError(f"unsupported schema reference: {reference}")
                target = reference if reference.startswith("#") else "contracts/" + reference
                schema_reference(path + target if target.startswith("#") else target, (*parents, key))
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(node)


def validate_form(data, form, *, allow_legacy_evidence=False):
    from jsonschema import Draft202012Validator

    schema = read_json(SCHEMA)
    if form == "Expanded" and allow_legacy_evidence:
        # Archived expanded maps predate the public "absent" value.
        evidence = schema["$defs"]["Proof"]["properties"]["evidence"]
        evidence["oneOf"].append({"const": "ausente".upper()})
    Draft202012Validator.check_schema(schema)
    del schema["oneOf"]
    schema["$ref"] = f"#/$defs/{form}"
    if error := next(Draft202012Validator(schema).iter_errors(data), None):
        raise ValueError(f"{error.json_path}: {error.message}")


def validate_map(data, *, allow_legacy_evidence=True):
    """Validate an expanded map, including stored maps with legacy evidence."""
    validate_form(data, "Expanded", allow_legacy_evidence=allow_legacy_evidence)
    names = {op: op for op in data["operations"]}
    refs = set()
    active = set()
    for op, row in data["operations"].items():
        is_cli = row["mcp_name"] is None
        if is_cli != ("cli" in row):
            raise ValueError(f"{op}: CLI link must have a null MCP name")
        names_to_add = list(row["aliases"])
        if not is_cli and row["mcp_name"] != op:
            names_to_add.append(row["mcp_name"])
        for name in names_to_add:
            if name in names:
                raise ValueError(f"alias collision: {name} ({names[name]}, {op})")
            names[name] = op

        selected = set()
        for variant in row["variants"]:
            selectors = set(variant["profiles"])
            if selected & selectors:
                raise ValueError(f"{op}: ambiguous guard for {sorted(selected & selectors)}")
            selected.update(selectors)
            refs.update(variant["schema_refs"])
            if any(code not in data["remedies"] for code in variant["remedies"]):
                raise ValueError(f"{op}: unknown remedy")
            expected = {"description", "input_sha256"} if row["mcp_name"] else set()
            if variant.keys() & {"description", "input_sha256"} != expected:
                raise ValueError(f"{op}: missing or unexpected MCP input pin")
        if is_cli != (selected == {"CLI"}) or (not is_cli and "CLI" in selected):
            raise ValueError(f"{op}: invalid CLI/MCP profile")
        if sorted({PROFILES.get(profile, profile) for profile in selected}) != sorted(row["lane_profiles"]):
            raise ValueError(f"{op}: variant profiles disagree with lane_profiles")
        if any(link not in data["operations"] for link in row.get("related_ops", ())):
            raise ValueError(f"{op}: unresolved related operation")

        actions = set()
        for action in row.get("actions", ()):
            if not set(action["profiles"]) <= selected:
                raise ValueError(f"{op}: action {action['kind']} has an unavailable profile")
            for profile in action["profiles"]:
                for surface in action["surfaces"]:
                    key = (action["kind"], action["lane"], profile, surface)
                    if key in actions:
                        raise ValueError(f"{op}: ambiguous action {key}")
                    actions.add(key)
            if action["status"] == "active" and not is_cli:
                active.update(action["native"])
            if action["refusal"] not in data["remedies"]:
                raise ValueError(f"{op}: unknown action remedy {action['refusal']}")

    deferred = [row["capability"] for row in data["deferred"]]
    if len(set(deferred)) != len(deferred) or set(deferred) & active:
        raise ValueError("duplicate or contradictory deferred capability")
    for ref in sorted(refs):
        try:
            schema_reference(ref)
        except (OSError, KeyError, IndexError, TypeError) as error:
            raise ValueError(f"unresolved schema reference: {ref}") from error


def native_inventory(action, authority):
    """Read the action normalizer, gesture enum and guest/visual route selectors."""
    def capture(pattern, source, label):
        match = re.search(pattern, source, re.MULTILINE | re.DOTALL)
        if match is None:
            raise ValueError(f"cannot enumerate native {label}")
        return match[1]

    def arms(body):
        # Only arm patterns. String operands in branch bodies are not gestures.
        patterns = re.findall(r'^\s*("[\w-]+"(?:\s*\|\s*"[\w-]+")*)(?=\s*(?:if\b|=>))', body, re.MULTILINE)
        return {name for pattern in patterns for name in re.findall(r'"([\w-]+)"', pattern)}

    normalized = capture(r'\bmatch a\.kind\.as_str\(\)\s*\{(.*?)^        \}', action, "action arms")
    visual = capture(r'^(?:pub(?:\([^)]*\))?\s+)?enum Gesture\s*\{(.*?)^\}', authority, "gesture enum")
    direct = capture(r'^fn visual_gesture\b.*?\bmatch a\.kind\.as_str\(\)\s*\{(.*?)\n    \}\)',
                     authority, "visual route")
    guest = capture(r'let guest\s*=\s*matches!\(\s*p\.decision\.action\.kind\.as_str\(\),\s*(.*?)\);',
                    authority, "guest route")
    kinds = arms(normalized)
    visual_names = set(re.findall(r'^\s+([A-Z]\w*)\s*(?:\(|\{|,)', visual, re.MULTILINE))
    guest_names = set(re.findall(r'"([\w-]+)"', guest)) | {kind for kind in kinds if kind.startswith("guest_")}
    direct_names = arms(direct)
    if not all((kinds, visual_names, guest_names, direct_names)):
        raise ValueError("empty native capability inventory")
    return ({f"action:{name}" for name in kinds} | {f"visual:{name}" for name in visual_names}
            | {f"visual_route:{name}" for name in direct_names}
            | {f"guest:{name}" for name in guest_names})


def qualified(handler):
    return f"{handler.__module__}:{handler.__qualname__}"


def advertised(control, mcp):
    """Exercise the real tools/list message path with no application allocation."""
    source = BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}\n'
                     b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n')
    sink = BytesIO()
    mcp.serve(control, source, sink)
    replies = [json.loads(line) for line in sink.getvalue().splitlines()]
    return replies[1]["result"]["tools"]


def run_capability_fixture():
    """Source projection of src/ipc.rs::run_capabilities, checked against installed discovery in Lab."""
    return {
        "request": "standpoint.run.req/v1", "reply": "standpoint.run.reply/v1",
        "evidence_policy": "v1", "min_room_ms": {"atspi": 100, "cdp": 4000, "visual": 100},
        "max_request_bytes": 8192, "max_reply_bytes": 32768, "max_receipt_bytes": 1024, "max_steps": 16,
        "cdp_steps": {
            "unoffered": "unsupported_capability", "select": "unsupported_capability",
            "activation_min_room_ms": 9000,
            "click": {"delivery": {"editable": "unsupported_expectation", "activation": "unproved"},
                      "state": {"editable": "settles", "activation": "unsupported_expectation",
                                "handled_form_submit": "settles"},
                      "document": {"editable": "unsupported_expectation", "activation": "unsupported_expectation",
                                   "link_or_form": "settles_on_navigation"}},
            "type": {"value": {"editable": "settles"}},
            "key": {"state": {"enter": "unsupported_expectation", "other": "settles"},
                    "document": {"enter": "unsupported_expectation", "other": "unsupported_expectation",
                                 "form_enter": "settles_on_navigation"}},
        },
    }


def runtime_surface():
    from standpoint import cli, computer_use, control, mcp, protocol, session
    from standpoint.coordinator import TransportCoordinator

    def snapshot(server, registry=None):
        tools = advertised(server, mcp)
        if registry is None:
            dispatch = qualified(server.dispatch_mcp)
            return tools, {tool["name"]: dispatch for tool in tools}, {}
        handlers = {op: qualified(handler) for op, handler in server.dispatcher.handlers.items()}
        registered = {tool["name"]: registry.mcp_operation(tool["name"]) for tool in tools}
        return tools, handlers, registered

    with TemporaryDirectory(prefix="standpoint-tool-map-") as directory, ExitStack() as stack:
        state = Path(directory)
        coordinator = TransportCoordinator(state, allocate=None, vm_actor=cli._PreparedVmActor,
                                           vm_registry=cli.PreparedVmRegistry)
        stack.callback(coordinator.shutdown)
        cli._vm_control_contract(coordinator)
        # Assert the real registry's negotiated branch independently of an installed resident.
        revision = "a" * 40
        witness = dict(build_revision=revision, tool_map_sha256=sha256(load_map_bytes()).hexdigest(),
                       capabilities=run_capability_fixture())
        with (patch.object(coordinator, "_probe_mcp_run", return_value=witness),
              patch.object(mcp, "_server_info", return_value={"buildRevision": revision})):
            profiles = {"D": snapshot(coordinator, coordinator.registry)}
            reply = coordinator.dispatch_mcp("standpoint_capabilities", {"request_id": "surface", "dry_run": False},
                                             coordinator.identity)
            discovery = {key: reply["result"][key] for key in ("active_lanes", "tool_map_version", "tool_map_sha256",
                                                               "run") if key in reply["result"]}
        with patch.object(coordinator, "_probe_mcp_run", return_value=None):
            withheld = snapshot(coordinator, coordinator.registry)
            if (withheld[0] != [tool for tool in profiles["D"][0] if tool["name"] != protocol.RUN_TOOL]
                    or protocol.RUN in withheld[1] or coordinator.registry.run_capabilities is not None):
                raise ValueError("D: missing native run branch changed legacy discovery or retained run")
        for name, viewer in (("P", None), ("P-viewer", object())):
            subdir = state / name
            subdir.mkdir(mode=0o700)
            lane = control.BoundControl(subdir, request=object(), view=viewer, private_view=viewer is not None)
            stack.callback(lane.shutdown)
            profiles[name] = snapshot(lane, lane.dispatcher.registry)

        for name, config in (("R", {"replay_sha256": "fixture"}), ("R-program", {"placement": "private"})):
            subdir = state / name
            subdir.mkdir(mode=0o700)
            with (patch.object(control, "_configuration", return_value=config),
                  patch.object(control, "_peer"),
                  patch.object(computer_use, "EditorRecording", return_value=SimpleNamespace(sha="fixture"))):
                with closing(control.ResidentControl(subdir)) as lane:
                    profiles[name] = snapshot(lane, lane.dispatcher.registry)

        class EndpointClient:
            def endpoint(self, _host, _request):
                return '{"live":{"session":"fixture","run":"fixture"}}'

        # EndpointControl imports HostError even when the status is supplied by the fixture.
        if "standpoint._native" not in sys.modules:
            stack.enter_context(patch.dict(sys.modules, {"standpoint._native": SimpleNamespace(HostError=RuntimeError)}))
        profiles["E"] = snapshot(mcp.EndpointControl(EndpointClient(), "fixture", {}))

    parser = cli._parser()
    commands = next(action.choices for action in parser._actions if action.dest == "command")
    host = next(action.choices for action in commands["host"]._actions if action.dest == "op")
    cli_commands = {(name,) for name in commands if name != "host"} | {("host", name) for name in host}
    cli_symbols = {qualified(value) for module in (cli, session) for value in vars(module).values()
                   if callable(value) and getattr(value, "__module__", None) == module.__name__}

    aliases = {}
    for name in ("DynamicRequest", "ProvisionedRequest"):
        for branch in protocol._DEFS[name]["oneOf"]:
            op = branch["properties"]["op"]
            if "enum" in op:
                canonical, *spellings = op["enum"]
                aliases.setdefault(canonical, set()).update(spellings)
    return profiles, cli_commands, aliases, protocol._canonical_op, cli_symbols, discovery


def projected_variants(data, selector):
    for op, row in data["operations"].items():
        if row["mcp_name"] is not None:
            for variant in row["variants"]:
                if selector in variant["profiles"]:
                    yield op, row, variant


def branch_names(schema, path):
    definitions = schema.get("$defs", {})

    def resolve(node):
        if "$ref" in node:
            return definitions[node["$ref"].removeprefix("#/$defs/")]
        return node

    def forms(node):
        node = resolve(node)
        yield node.get("properties", {})
        for branch in node.get("oneOf", ()):
            yield from forms(branch)

    nodes = [schema]
    for part in path.split("."):
        nodes = [fields[part] for node in nodes for fields in forms(node) if part in fields]
    names = set()
    for node in nodes:
        for fields in forms(node):
            kind = resolve(fields.get("kind", {}))
            names.update(kind["enum"] if "enum" in kind else (kind["const"],) if "const" in kind else ())
    return names


def check_surface(data, surface):
    profiles, cli_commands, aliases, canonicalize, cli_symbols, discovery = surface
    errors = []
    if discovery.get("tool_map_sha256") != sha256(render_map(data)).hexdigest():
        errors.append("D: tool map digest drift")
    if discovery.get("tool_map_version") != data["version"]:
        errors.append("D: tool map version drift")
    lanes = {}
    for _, row, _ in projected_variants(data, "D"):
        for action in row.get("actions", ()):
            if action["status"] == "active" and "D" in action["profiles"]:
                for name in action["surfaces"]:
                    lanes.setdefault(name, set()).add(action["lane"])
    if discovery.get("active_lanes") != {name: sorted(values) for name, values in lanes.items()}:
        errors.append("D: active lane drift")
    if discovery.get("run") != run_capability_fixture():
        errors.append("D: negotiated run capability drift")
    cli_expected = {tuple(row["cli"]): row["variants"][0]["handler"]
                    for row in data["operations"].values() if "cli" in row}
    for path in sorted(cli_commands ^ cli_expected.keys()):
        errors.append(f"CLI command drift: {' '.join(path)}")
    for path, handler in cli_expected.items():
        if handler not in cli_symbols:
            errors.append(f"CLI: unresolved handler for {' '.join(path)}: {handler}")
    for op, row in data["operations"].items():
        if set(row["aliases"]) != aliases.get(op, set()) or any(canonicalize(alias) != op for alias in row["aliases"]):
            errors.append(f"raw alias drift: {op}")
    for selector, (tools, handlers, registered) in profiles.items():
        expected = {row["mcp_name"]: (op, variant) for op, row, variant in projected_variants(data, selector)}
        live = {tool["name"]: tool for tool in tools}
        if len(live) != len(tools):
            errors.append(f"{selector}: duplicate MCP tool name")
        if live.keys() == expected.keys() and list(live) != list(expected):
            errors.append(f"{selector}: MCP tool order drift")
        for name in sorted(live.keys() ^ expected.keys()):
            errors.append(f"{selector}: {'undeclared' if name in live else 'missing'} MCP tool {name}")
        expected_ops = {op for op, _ in expected.values()}
        for op in sorted(handlers.keys() - expected_ops):
            errors.append(f"{selector}: undeclared handler {op}")

        for name, (op, variant) in expected.items():
            if handlers.get(op) != variant["handler"]:
                errors.append(f"{selector}: handler drift for {op}: expected {variant['handler']}")
            if selector != "E" and registered.get(name) != op:
                errors.append(f"{selector}: registry binding drift for {name}")
            tool = live.get(name)
            if tool is None:
                continue
            if tool.get("description") != variant["description"]:
                errors.append(f"{selector}: description drift for {name}")
            schema = tool.get("inputSchema", {})
            if schema_digest(schema) != variant["input_sha256"]:
                errors.append(f"{selector}: input schema drift for {name}")
            for path, branches in variant.get("branches", {}).items():
                actual = branch_names(schema, path)
                label = path.split(".")[-1]
                for kind in sorted(set(branches) - actual):
                    errors.append(f"{selector}: missing {label} branch {kind}")
                for kind in sorted(actual - set(branches), key=str):
                    errors.append(f"{selector}: undeclared {label} branch {kind}")
                if path in {"action", "decision.action"} and selector in {"D", "P", "P-viewer"}:
                    declared = {action["kind"] for action in data["operations"][op].get("actions", ())
                                if action["status"] == "active" and selector in action["profiles"]}
                    for kind in sorted(set(branches) ^ declared):
                        errors.append(f"{selector}: action declaration drift for {kind}")
    return errors


def check_native(data, action, authority):
    actual = native_inventory(action, authority)
    active = {cap for row in data["operations"].values() if row["mcp_name"] for item in row.get("actions", ())
              if item["status"] == "active" for cap in item["native"]}
    deferred = {row["capability"] for row in data["deferred"] if row["reason"].strip()}
    return ([f"unmapped native capability: {cap}" for cap in sorted(actual - active - deferred)]
            + [f"stale native capability: {cap}" for cap in sorted((active | deferred) - actual)])


def check(data, surface=None):
    validate_map(data, allow_legacy_evidence=False)
    if surface is None:
        surface = runtime_surface()
    return check_surface(data, surface) + check_native(data, (ROOT / "src/action.rs").read_text(),
                                                       (ROOT / "src/authority.rs").read_text())


def tools_projection(data, surface):
    result = {}
    for selector, (tools, _, _) in surface[0].items():
        schemas = {tool["name"]: tool["inputSchema"] for tool in tools}
        result[selector] = {"tools": [
            {"name": name, "description": variant["description"], "inputSchema": schemas[name]}
            for _, row, variant in projected_variants(data, selector) if (name := row["mcp_name"])
        ]}
    return result


def project(data, kind, surface):
    if kind == "run-schema":
        return run_schema_projection()
    if kind == "tools":
        return json.dumps(tools_projection(data, surface), indent=2, ensure_ascii=False)
    if kind == "capabilities":
        profiles = {}
        for selector in PROFILES:
            variants = list(projected_variants(data, selector))
            profiles[selector] = {
                "profile": PROFILES[selector],
                "tools": [row["mcp_name"] for _, row, _ in variants],
                "lanes": sorted({a["lane"] for _, row, _ in variants for a in row.get("actions", ())
                                 if a["status"] == "active" and selector in a["profiles"]}),
                "async_sessions": selector == "D",
            }
        *_, discovery = surface
        profiles["D"].update(discovery)
        return json.dumps(profiles, indent=2)
    run = data["operations"]["standpoint.run"]
    if kind == "map":
        lines = ["<!-- BEGIN TOOL MAP INVENTORY -->",
                 "Call `standpoint_capabilities` for the active lanes, blockers and tool-map digest. "
                 "Pass `detail: true` to retrieve the full map.",
                 f"Profile D advertises `{run['mcp_name']}` and `result.run` together when the installed build, "
                 "tool map and native run branch match.", "",
                 "| Operation | MCP tool or CLI | Profile |",
                 "|---|---|---|"]
        for op, row in data["operations"].items():
            entry = row["mcp_name"] or "standpoint " + " ".join(row["cli"])
            lines.append(f"| `{op}` | `{entry}` | {', '.join(row['lane_profiles'])} |")
        lines.extend(["", "| Action | Lane | Profile | Surface | Status | Minimum proof | Reason |",
                      "|---|---|---|---|---|---|---|"])
        for row in data["operations"].values():
            for action in row.get("actions", ()):
                levels = ", ".join(sorted({entry["level"] for entry in action["proof"]}))
                status = action["status"] + (f" ({action['unit']})" if "unit" in action else "")
                lines.append(f"| `{action['kind']}` | {action['lane']} | {', '.join(action['profiles'])} | "
                             f"{', '.join(action['surfaces'])} | {status} | {levels} | {action.get('reason', '')} |")
        lines.extend(["", "| Deferred native capability | Reason |", "|---|---|"])
        for item in data["deferred"]:
            lines.append(f"| `{item['capability']}` | {item['reason']} |")
        lines.append("<!-- END TOOL MAP INVENTORY -->")
        return "\n".join(lines)

    lines = ["<!-- BEGIN TOOL MAP REFUSALS -->",
             "`tools/list` supplies self-contained input schemas. Resolve `$ref` within each tool's schema. "
             "For `-32602`, use the reply's field path and `next_action`.", "",
             f"**`{run['mcp_name']}`** " + " ".join(run["variants"][0]["limits"]), "",
             "| Reply or symptom | Retryable | Next action |", "|---|---|---|"]
    for code, remedy in data["remedies"].items():
        lines.append(f"| `{code}` | {'yes' if remedy['retryable'] else 'no'} | {remedy['next_action']} |")
    lines.append("<!-- END TOOL MAP REFUSALS -->")
    return "\n".join(lines)


def projection_bytes(data, kind, surface):
    return (project(data, kind, surface) + "\n").encode("utf-8")


def check_projections(data, surface, documents):
    first = {kind: projection_bytes(data, kind, surface) for kind in PROJECTIONS}
    fresh_data, fresh_surface = load_map(), runtime_surface()
    errors = [f"{kind} projection is nondeterministic" for kind, section in first.items()
              if projection_bytes(fresh_data, kind, fresh_surface) != section]
    for kind, filename in PROJECTION_DOCS.items():
        section = first[kind]
        lines = section.splitlines()
        document = documents[filename]
        if (any(sum(doc.count(marker) for doc in documents.values()) != 1 for marker in (lines[0], lines[-1]))
                or not (document.startswith(section) or b"\n" + section in document)):
            errors.append(f"{filename}: tool-map projection differs (run --emit {kind})")
    return errors


def python_symbols(body, prefix=""):
    for node in body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            yield prefix + node.name
            if isinstance(node, ast.ClassDef):
                yield from python_symbols(node.body, prefix + node.name + ".")
        elif isinstance(node, ast.Assign):
            yield from (prefix + target.id for target in node.targets if isinstance(target, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            yield prefix + node.target.id


def rust_symbols(source):
    # Keep line starts while masking comments and literals. Scope named items by rustfmt indentation.
    code = RUST_NON_CODE.sub(lambda match: re.sub(r"[^\n]", " ", match[0]), source)
    scopes = []
    for item in RUST_ITEM.finditer(code):
        indent = len(item["indent"])
        while scopes and indent <= scopes[-1][0]:
            scopes.pop()
        if indent != (scopes[-1][0] + 4 if scopes else 0):
            continue
        name = item["module"] or item["owner"] or item["name"]
        if not item["owner"]:
            yield "::".join([scope for _, scope in scopes] + [name])
        if item["module"] or item["owner"]:
            scopes.append((indent, name))


def check_coordinates(document):
    errors, contents, symbols = [], {}, {}
    for row, text in enumerate(document.decode("utf-8").splitlines(), 1):
        for label in re.findall(r"`([^`]+)`", text):
            reference = FILE_REFERENCE.fullmatch(label)
            if not reference:
                continue
            path, location = Path(reference["path"]), reference["location"]
            if location is None and path.suffix not in FILE_SUFFIXES:
                continue
            if path.suffix == ".py" and path.parent == Path("."):
                path = Path("standpoint") / path
            source = (ROOT / path).resolve()
            if not source.is_relative_to(ROOT) or not source.is_file():
                errors.append(f"MAP.md:{row}: missing source for {label}")
                continue
            if location is None:
                continue
            line = re.fullmatch(r":([0-9]+)", location)
            symbol = SYMBOL_REFERENCE.fullmatch(location)
            if not (line or symbol):
                errors.append(f"MAP.md:{row}: invalid source coordinate {label}")
                continue
            if source not in contents:
                contents[source] = source.read_text(encoding="utf-8")
            if line and not 1 <= int(line[1]) <= len(contents[source].splitlines()):
                errors.append(f"MAP.md:{row}: missing line for {label}")
            if symbol:
                if source not in symbols:
                    if path.suffix == ".py":
                        symbols[source] = set(python_symbols(ast.parse(contents[source], filename=path).body))
                    elif path.suffix == ".rs":
                        symbols[source] = set(rust_symbols(contents[source]))
                    else:
                        symbols[source] = set()
                if symbol["symbol"] not in symbols[source]:
                    errors.append(f"MAP.md:{row}: missing symbol for {label}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="check the runtime, documentation and source coordinates")
    mode.add_argument("--emit", choices=PROJECTIONS,
                      help="print a checked projection; map and runbook include insertion markers")
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT))
    try:
        if args.emit == "run-schema":
            print(run_schema_projection())
            return 0
        data = read_json(MAP)
        if "authoring" in data:
            validate_form(data, "Authoring")
            data = expand_map(data)
        surface = runtime_surface()
        errors = check(data, surface)
        if args.check and not errors:
            documents = {filename: (ROOT / filename).read_bytes() for filename in PROJECTION_DOCS.values()}
            errors = check_projections(data, surface, documents) + check_coordinates(documents["MAP.md"])
            if run_schema_projection() not in (ROOT / "standpoint/protocol.py").read_text():
                errors.append("standpoint/protocol.py: generated run input schema drift")
        if errors:
            for error in errors:
                print(error, file=sys.stderr)
            return 1
        if args.emit:
            sys.stdout.buffer.write(projection_bytes(data, args.emit, surface))
        else:
            tools = {row["mcp_name"] for row in data["operations"].values() if row["mcp_name"] is not None}
            print(f"{len(tools)} MCP tools, 0 unexplained drift")
            for op, row in data["operations"].items():
                for work in row.get("planned", ()):
                    print(f"planned {op} ({work['unit']}): {work['change']}")
                for action in row.get("actions", ()):
                    if action["status"] == "planned":
                        print(f"planned {op} {action['kind']} ({', '.join(action['surfaces'])}, {action['unit']}): "
                              f"{action['reason']}")
            for row in data["deferred"]:
                print(f"deferred {row['capability']}: {row['reason']}")
        return 0
    except (OSError, ValueError, ImportError, KeyError, TypeError, SyntaxError) as error:
        print(f"tool map: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
