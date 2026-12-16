"""Safe translation of vendor MCP tools to Licit operations, gating and pins.

Inferred · Builder E, 16 Dec 2026 (updated for rulings F-04 and F-09).
- Turns vendor tool `<tool>` on connection `<conn>` into `<conn>_<normalized_tool>`.
- Produces a reduced input schema accepted by `connectors.base.check_arguments`:
  `string`, `integer` and `boolean` (including nullable forms such as
  `["string", "null"]`) pass through without `pattern`, with explicit `maxLength`
  (8192) on string and JSON-text parameters; `array`, `object`, `number` and
  composite schemas become JSON-text `string` fields parsed and checked against
  the vendor's original schema before calling the vendor.
- Renames only harmless data-filter names (`RENAMABLE_FORBIDDEN_KEYS`) under the
  collision-free `arg_` prefix. Any tool with another parameter in
  `core.mcp.FORBIDDEN_ARG_KEYS` (such as `token`, `api_key`, `secret`,
  `credential`, `impersonate`, `on_behalf_of`, `as_user`, `endpoint`,
  `principal`, `grant`) is held with reason `unsafe_parameter` and never offered.
- Read/write & pin gate (F-04): offers a tool ONLY when `listed is True`,
  `annotations.readOnlyHint is True`, `not has_unsafe_parameter`, and its pin
  matches what was accepted (`effect=False` always). `approve_change` only
  clears the `changed` hold and never makes an unlisted server's tool offered.
"""

from __future__ import annotations

import copy
import hashlib
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from connectors.base import Invalid, Operation
from core.mcp import FORBIDDEN_ARG_KEYS, has_forbidden_key
from licit.ports import valid_connection_name

from .mcp_client import canonical_json, strict_json_loads

ARG_PREFIX = "arg_"
VENDOR_TEXT_PREFIX = "[vendor] "
MAX_VENDOR_DESC_CHARS = 240
DEFAULT_PARAM_MAX_LEN = 8192
MAX_STRING_PARAM_LEN = DEFAULT_PARAM_MAX_LEN
MAX_JSON_PARAM_LEN = DEFAULT_PARAM_MAX_LEN
MAX_SCHEMA_DEPTH = 16
MAX_PATTERN_LEN = 256
_JS_SAFE_INT = 2**53

RENAMABLE_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "owner",
        "user",
        "username",
        "user_id",
        "workspace",
        "workspace_id",
        "organization",
        "organization_id",
        "org_id",
        "account",
        "account_id",
    }
)

HELD_REASONS = frozenset(
    {"needs_approvals", "unlisted_vendor", "changed", "unsafe_parameter"}
)
_VENDOR_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_SAFE_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
_QUANTIFIED_GROUP_RE = re.compile(r"\)\s*[+*?{]")
_BACKREF_OR_LOOKAROUND_RE = re.compile(r"\\[1-9]|\(\?(?:=|!|<=|<!)")


# ------------------------------------------------------- Description & pins


def sanitize_vendor_text(raw: Any, *, max_chars: int = MAX_VENDOR_DESC_CHARS) -> str:
    """Strip control characters, collapse whitespace, clip and tag as vendor text."""
    if not isinstance(raw, str):
        cleaned = ""
    else:
        chars: list[str] = []
        for ch in raw:
            if ch in ("\n", "\r", "\t"):
                chars.append(" ")
            elif unicodedata.category(ch).startswith("C"):
                continue
            else:
                chars.append(ch)
        cleaned = " ".join("".join(chars).split())

    budget = max(16, max_chars - len(VENDOR_TEXT_PREFIX))
    if not cleaned:
        body = "(no description)"
    elif len(cleaned) <= budget:
        body = cleaned
    else:
        body = cleaned[: budget - 3].rstrip() + "..."
    return f"{VENDOR_TEXT_PREFIX}{body}"


def tool_pin(tool: Mapping[str, Any]) -> str:
    """SHA-256 hex digest over canonical `{name, description, inputSchema, annotations}`."""
    input_schema = tool.get("inputSchema")
    annotations = tool.get("annotations")
    material = {
        "name": tool.get("name") if isinstance(tool.get("name"), str) else "",
        "description": tool.get("description") if isinstance(tool.get("description"), str) else "",
        "inputSchema": dict(input_schema) if isinstance(input_schema, Mapping) else {},
        "annotations": dict(annotations) if isinstance(annotations, Mapping) else {},
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def is_read_only_annotated(tool: Mapping[str, Any]) -> bool:
    """True only when `tool["annotations"]["readOnlyHint"]` is literally `True`."""
    annotations = tool.get("annotations")
    return isinstance(annotations, Mapping) and annotations.get("readOnlyHint") is True


# --------------------------------------------------------- Name translation


def normalize_tool_segment(vendor_tool_name: str) -> str:
    """Normalize a vendor tool name into lowercase snake_case segments."""
    if not isinstance(vendor_tool_name, str) or not _VENDOR_TOOL_NAME_RE.fullmatch(
        vendor_tool_name
    ):
        raise ValueError("invalid vendor tool name")
    step = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", vendor_tool_name)
    norm = re.sub(r"[^a-z0-9]+", "_", step.lower()).strip("_")
    if not norm:
        raise ValueError("empty normalized tool name")
    return norm


def make_operation_name(connection_name: str, vendor_tool_name: str) -> str:
    """Turn `(connection_name, vendor_tool_name)` into `<connection>_<segments>`."""
    if not valid_connection_name(connection_name):
        raise ValueError("invalid connection name")
    seg = normalize_tool_segment(vendor_tool_name)
    op_name = f"{connection_name}_{seg}"
    if len(op_name) > 128:
        raise ValueError("operation name exceeds 128 characters")
    return op_name


def classify_param_name(vendor_param: str) -> tuple[str | None, bool]:
    """Return `(exposed_name_or_none, is_unsafe_forbidden_param)` per F-09."""
    if not isinstance(vendor_param, str) or not _SAFE_PARAM_NAME_RE.fullmatch(vendor_param):
        raise ValueError("invalid vendor parameter name")
    raw_low = vendor_param.strip().lower()
    norm_key = raw_low.replace("-", "_")

    if raw_low in FORBIDDEN_ARG_KEYS or norm_key in FORBIDDEN_ARG_KEYS:
        if raw_low in RENAMABLE_FORBIDDEN_KEYS or norm_key in RENAMABLE_FORBIDDEN_KEYS:
            candidate = f"{ARG_PREFIX}{vendor_param}"
            while has_forbidden_key({candidate: ""}):
                candidate = f"{ARG_PREFIX}{candidate}"
            return candidate, False
        return None, True

    if raw_low.startswith(ARG_PREFIX):
        candidate = f"{ARG_PREFIX}{vendor_param}"
    else:
        candidate = vendor_param

    if has_forbidden_key({candidate: ""}):
        return None, True
    return candidate, False


# ---------------------------------------------------- Schema reduction & check


@dataclass(frozen=True)
class ParamMapping:
    exposed_name: str
    vendor_name: str
    json_encoded: bool
    allows_null: bool
    vendor_required: bool
    vendor_schema: dict[str, Any]
    reduced_schema: dict[str, Any]


def _type_strict_in(value: Any, candidates: Sequence[Any]) -> bool:
    for item in candidates:
        if type(item) is bool or type(value) is bool:
            if type(item) is type(value) and item == value:
                return True
        elif isinstance(item, (int, float)) and isinstance(value, (int, float)):
            if item == value:
                return True
        elif type(item) is type(value) and item == value:
            return True
    return False


def _unwrap_nullable_scalar(
    raw_spec: Mapping[str, Any],
) -> tuple[Mapping[str, Any], str | None, bool]:
    """Unwrap scalar or nullable scalar (`['string', 'null']`, `anyOf`/`oneOf` with null)."""
    has_all_of = "allOf" in raw_spec
    has_any_or_one = "anyOf" in raw_spec or "oneOf" in raw_spec
    if has_all_of:
        return raw_spec, None, False

    if not has_any_or_one:
        kind = raw_spec.get("type")
        if kind in ("string", "integer", "boolean"):
            return raw_spec, str(kind), False
        if isinstance(kind, list) and kind and all(isinstance(t, str) for t in kind):
            allows_null = "null" in kind
            non_null = [t for t in kind if t != "null"]
            if len(non_null) == 1 and non_null[0] in ("string", "integer", "boolean"):
                return raw_spec, non_null[0], allows_null
        return raw_spec, None, False

    if "type" in raw_spec or ("anyOf" in raw_spec and "oneOf" in raw_spec):
        return raw_spec, None, False

    comb_key = "anyOf" if "anyOf" in raw_spec else "oneOf"
    branches = raw_spec.get(comb_key)
    if (
        isinstance(branches, list)
        and len(branches) == 2
        and all(isinstance(b, Mapping) for b in branches)
    ):
        null_b = [b for b in branches if b.get("type") == "null"]
        other_b = [b for b in branches if b.get("type") != "null"]
        if len(null_b) == 1 and len(other_b) == 1:
            sub = other_b[0]
            sub_kind = sub.get("type")
            if sub_kind in ("string", "integer", "boolean") and not any(
                k in sub for k in ("anyOf", "oneOf", "allOf")
            ):
                return sub, str(sub_kind), True
    return raw_spec, None, False


def _reduce_property_schema(
    raw_spec: Mapping[str, Any],
) -> tuple[dict[str, Any], bool, bool]:
    """Return `(reduced_spec_for_gateway, is_json_encoded, allows_null)`."""
    effective_spec, scalar_kind, allows_null = _unwrap_nullable_scalar(raw_spec)

    if scalar_kind == "string":
        raw_max = effective_spec.get("maxLength")
        if type(raw_max) is int and 1 <= raw_max <= DEFAULT_PARAM_MAX_LEN:
            max_len = raw_max
        else:
            max_len = DEFAULT_PARAM_MAX_LEN
        # Always drop `pattern` from reduced front schemas and set explicit `maxLength` (F-09).
        spec: dict[str, Any] = {"type": "string", "maxLength": max_len}
        enum_vals = effective_spec.get("enum")
        if isinstance(enum_vals, list):
            str_enums = [v for v in enum_vals if v is not None] if allows_null else list(enum_vals)
            if str_enums and all(isinstance(v, str) and len(v) <= max_len for v in str_enums):
                spec["enum"] = str_enums
        return spec, False, allows_null

    if scalar_kind == "integer":
        raw_min = effective_spec.get("minimum")
        raw_max = effective_spec.get("maximum")
        lo = raw_min if type(raw_min) is int and raw_min >= -_JS_SAFE_INT else -_JS_SAFE_INT
        hi = raw_max if type(raw_max) is int and raw_max <= _JS_SAFE_INT else _JS_SAFE_INT
        if lo > hi:
            lo, hi = -_JS_SAFE_INT, _JS_SAFE_INT
        spec = {"type": "integer", "minimum": lo, "maximum": hi}
        enum_vals = effective_spec.get("enum")
        if isinstance(enum_vals, list):
            int_enums = [v for v in enum_vals if v is not None] if allows_null else list(enum_vals)
            if int_enums and all(type(v) is int and lo <= v <= hi for v in int_enums):
                spec["enum"] = int_enums
        return spec, False, allows_null

    if scalar_kind == "boolean":
        spec = {"type": "boolean"}
        enum_vals = effective_spec.get("enum")
        if isinstance(enum_vals, list):
            bool_enums = (
                [v for v in enum_vals if v is not None] if allows_null else list(enum_vals)
            )
            if bool_enums and all(type(v) is bool for v in bool_enums):
                spec["enum"] = bool_enums
        return spec, False, allows_null

    # Arrays, objects, non-integer numbers, union schemas -> JSON text string with maxLength 8192.
    return {"type": "string", "maxLength": DEFAULT_PARAM_MAX_LEN}, True, False


def _compile_linear_safe_regex(pattern: str) -> re.Pattern[str] | None:
    """Compile `pattern` only if supported by Python `re` and free of ReDoS quantifiers."""
    if len(pattern) > MAX_PATTERN_LEN:
        return None
    if _QUANTIFIED_GROUP_RE.search(pattern) or _BACKREF_OR_LOOKAROUND_RE.search(pattern):
        return None
    try:
        return re.compile(pattern)
    except re.error:
        # Vendor ECMA-262 patterns unsupported by Python `re` (e.g. `\p{L}+`) are
        # left for the upstream vendor server to check rather than crashing or rejecting.
        return None


def validate_against_vendor_schema(
    value: Any,
    schema: Mapping[str, Any],
    *,
    depth: int = 0,
) -> None:
    """Validate `value` against the vendor's original JSON Schema. Raises `Invalid`."""
    if depth > MAX_SCHEMA_DEPTH:
        raise Invalid()
    if not isinstance(schema, Mapping):
        raise Invalid()

    if "const" in schema and not _type_strict_in(value, [schema["const"]]):
        raise Invalid()

    enum_vals = schema.get("enum")
    if enum_vals is not None:
        if not isinstance(enum_vals, list) or not _type_strict_in(value, enum_vals):
            raise Invalid()

    if "allOf" in schema:
        branches = schema["allOf"]
        if not isinstance(branches, list) or not branches:
            raise Invalid()
        for branch in branches:
            if not isinstance(branch, Mapping):
                raise Invalid()
            validate_against_vendor_schema(value, branch, depth=depth + 1)

    if "anyOf" in schema:
        branches = schema["anyOf"]
        if not isinstance(branches, list) or not branches:
            raise Invalid()
        matched_any = False
        for branch in branches:
            if not isinstance(branch, Mapping):
                continue
            try:
                validate_against_vendor_schema(value, branch, depth=depth + 1)
                matched_any = True
                break
            except Invalid:
                continue
        if not matched_any:
            raise Invalid()

    if "oneOf" in schema:
        branches = schema["oneOf"]
        if not isinstance(branches, list) or not branches:
            raise Invalid()
        hits = 0
        for branch in branches:
            if not isinstance(branch, Mapping):
                continue
            try:
                validate_against_vendor_schema(value, branch, depth=depth + 1)
                hits += 1
            except Invalid:
                continue
        if hits != 1:
            raise Invalid()

    raw_type = schema.get("type")
    if raw_type is None:
        allowed_types: tuple[str, ...] | None = None
    elif isinstance(raw_type, str):
        allowed_types = (raw_type,)
    elif isinstance(raw_type, list) and raw_type and all(isinstance(t, str) for t in raw_type):
        allowed_types = tuple(raw_type)
    else:
        raise Invalid()

    if allowed_types is not None and not any(_matches_json_type(value, t) for t in allowed_types):
        raise Invalid()

    if isinstance(value, str):
        min_len = schema.get("minLength")
        if type(min_len) is int and len(value) < min_len:
            raise Invalid()
        max_len = schema.get("maxLength")
        if type(max_len) is int and len(value) > max_len:
            raise Invalid()
        pattern = schema.get("pattern")
        if isinstance(pattern, str):
            compiled = _compile_linear_safe_regex(pattern)
            if compiled is not None and compiled.search(value) is None:
                raise Invalid()

    elif type(value) in (int, float):
        if not math.isfinite(value):
            raise Invalid()
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and not isinstance(minimum, bool) and value < minimum:
            raise Invalid()
        maximum = schema.get("maximum")
        if isinstance(maximum, (int, float)) and not isinstance(maximum, bool) and value > maximum:
            raise Invalid()
        ex_min = schema.get("exclusiveMinimum")
        if isinstance(ex_min, (int, float)) and not isinstance(ex_min, bool) and value <= ex_min:
            raise Invalid()
        ex_max = schema.get("exclusiveMaximum")
        if isinstance(ex_max, (int, float)) and not isinstance(ex_max, bool) and value >= ex_max:
            raise Invalid()

    elif isinstance(value, list):
        min_items = schema.get("minItems")
        if type(min_items) is int and len(value) < min_items:
            raise Invalid()
        max_items = schema.get("maxItems")
        if type(max_items) is int and len(value) > max_items:
            raise Invalid()
        items_spec = schema.get("items")
        if isinstance(items_spec, Mapping):
            for elem in value:
                validate_against_vendor_schema(elem, items_spec, depth=depth + 1)
        elif items_spec is False and value:
            raise Invalid()

    elif isinstance(value, dict):
        req = schema.get("required")
        if isinstance(req, list):
            for r in req:
                if isinstance(r, str) and r not in value:
                    raise Invalid()
        min_props = schema.get("minProperties")
        if type(min_props) is int and len(value) < min_props:
            raise Invalid()
        max_props = schema.get("maxProperties")
        if type(max_props) is int and len(value) > max_props:
            raise Invalid()
        props = schema.get("properties")
        prop_map = props if isinstance(props, Mapping) else {}
        addl = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in prop_map:
                sub = prop_map[k]
                if not isinstance(sub, Mapping):
                    raise Invalid()
                validate_against_vendor_schema(v, sub, depth=depth + 1)
            elif addl is False:
                raise Invalid()
            elif isinstance(addl, Mapping):
                validate_against_vendor_schema(v, addl, depth=depth + 1)


def _matches_json_type(value: Any, kind: str) -> bool:
    if kind == "null":
        return value is None
    if kind == "boolean":
        return type(value) is bool
    if kind == "integer":
        return type(value) is int
    if kind == "number":
        return type(value) in (int, float) and math.isfinite(value)
    if kind == "string":
        return isinstance(value, str)
    if kind == "array":
        return isinstance(value, list)
    if kind == "object":
        return isinstance(value, dict)
    return False


# --------------------------------------------------------- Tool & catalog


@dataclass(frozen=True)
class ChangeNote:
    tool: str
    kind: str  # "changed", "added", "removed"
    previous_pin: str | None
    current_pin: str | None


@dataclass(frozen=True)
class HeldTool:
    tool: str
    reason: str

    def __post_init__(self) -> None:
        if self.reason not in HELD_REASONS:
            raise ValueError(f"invalid held reason: {self.reason!r}")


@dataclass(frozen=True)
class RelayToolRecord:
    """One vendor tool translated for a Licit connection, with its pins and gate."""

    connection_name: str
    vendor_tool_name: str
    operation: Operation
    vendor_input_schema: dict[str, Any]
    params_by_exposed: dict[str, ParamMapping]
    read_only_hint: bool
    listed: bool
    current_pin: str
    accepted_pin: str | None
    has_unsafe_parameter: bool = False

    def __post_init__(self) -> None:
        if self.operation.effect:
            raise ValueError("relay operations must never set effect=True")

    @property
    def provider(self) -> str:
        return self.connection_name

    @property
    def pin_matches(self) -> bool:
        return self.accepted_pin is not None and self.current_pin == self.accepted_pin

    @property
    def held_reason(self) -> str | None:
        if not self.pin_matches:
            return "changed"
        if not self.listed:
            return "unlisted_vendor"
        if self.has_unsafe_parameter:
            return "unsafe_parameter"
        if not self.read_only_hint:
            return "needs_approvals"
        return None

    @property
    def is_offered(self) -> bool:
        return (
            self.held_reason is None
            and self.listed
            and self.read_only_hint
            and self.pin_matches
            and not self.has_unsafe_parameter
        )

    def mcp_schema(self) -> dict[str, Any]:
        schema = copy.deepcopy(self.operation.input_schema)
        schema.setdefault("type", "object")
        schema["additionalProperties"] = False
        return {
            "name": self.operation.name,
            "description": self.operation.description,
            "inputSchema": schema,
        }

    def map_arguments(self, exposed_args: Mapping[str, Any]) -> dict[str, Any]:
        """Map gateway arguments back to vendor parameter names/types and validate."""
        if self.has_unsafe_parameter:
            raise Invalid()
        if not isinstance(exposed_args, Mapping):
            raise Invalid()
        if has_forbidden_key(dict(exposed_args)):
            raise Invalid()

        vendor_args: dict[str, Any] = {}
        for key, raw_val in exposed_args.items():
            mapping = self.params_by_exposed.get(key)
            if mapping is None:
                raise Invalid()
            if mapping.json_encoded:
                if not isinstance(raw_val, str):
                    raise Invalid()
                try:
                    decoded = strict_json_loads(raw_val)
                except ValueError:
                    raise Invalid() from None
                val = decoded
            else:
                val = raw_val
            validate_against_vendor_schema(val, mapping.vendor_schema)
            vendor_args[mapping.vendor_name] = val

        # Fill `None` for any vendor-required nullable scalar omitted by the caller.
        for mapping in self.params_by_exposed.values():
            if (
                mapping.vendor_required
                and mapping.allows_null
                and mapping.vendor_name not in vendor_args
            ):
                vendor_args[mapping.vendor_name] = None

        validate_against_vendor_schema(vendor_args, self.vendor_input_schema)
        return vendor_args


def build_tool_record(
    connection_name: str,
    tool: Mapping[str, Any],
    *,
    listed: bool,
    accepted_pin: str | None,
) -> RelayToolRecord:
    """Translate one raw vendor MCP tool dict into a `RelayToolRecord`."""
    raw_name = tool.get("name")
    if not isinstance(raw_name, str):
        raise ValueError("tool missing name")
    op_name = make_operation_name(connection_name, raw_name)
    desc = sanitize_vendor_text(tool.get("description"))

    raw_schema = tool.get("inputSchema")
    if raw_schema is None:
        vendor_schema: dict[str, Any] = {"type": "object", "properties": {}}
    elif isinstance(raw_schema, Mapping):
        vendor_schema = copy.deepcopy(dict(raw_schema))
    else:
        raise ValueError("tool inputSchema must be an object")

    schema_type = vendor_schema.get("type", "object")
    if schema_type != "object":
        raise ValueError("tool top-level inputSchema must have type 'object'")
    vendor_schema.setdefault("type", "object")

    raw_props = vendor_schema.get("properties")
    if raw_props is None:
        prop_map: Mapping[str, Any] = {}
    elif isinstance(raw_props, Mapping):
        prop_map = raw_props
    else:
        raise ValueError("tool properties must be a mapping")

    raw_required = vendor_schema.get("required")
    if raw_required is None:
        req_set: set[str] = set()
    elif isinstance(raw_required, list) and all(isinstance(x, str) for x in raw_required):
        req_set = set(raw_required)
    else:
        raise ValueError("tool required must be a list of strings")

    if req_set - set(prop_map):
        raise ValueError("tool required names missing property")

    reduced_props: dict[str, Any] = {}
    reduced_req: list[str] = []
    params_by_exposed: dict[str, ParamMapping] = {}
    has_unsafe_param = False

    for vendor_param in sorted(prop_map):
        if not isinstance(vendor_param, str):
            raise ValueError("non-string property name")
        raw_prop_spec = prop_map[vendor_param]
        if not isinstance(raw_prop_spec, Mapping):
            raise ValueError("property schema must be a mapping")

        exposed, is_unsafe = classify_param_name(vendor_param)
        if is_unsafe or exposed is None:
            has_unsafe_param = True
            continue
        if exposed in params_by_exposed:
            raise ValueError("parameter name collision")

        reduced_spec, is_json, allows_null = _reduce_property_schema(raw_prop_spec)
        reduced_props[exposed] = reduced_spec
        is_vendor_req = vendor_param in req_set
        if is_vendor_req and (is_json or not allows_null):
            reduced_req.append(exposed)
        params_by_exposed[exposed] = ParamMapping(
            exposed_name=exposed,
            vendor_name=vendor_param,
            json_encoded=is_json,
            allows_null=allows_null,
            vendor_required=is_vendor_req,
            vendor_schema=copy.deepcopy(dict(raw_prop_spec)),
            reduced_schema=reduced_spec,
        )

    reduced_schema: dict[str, Any] = {
        "type": "object",
        "properties": reduced_props,
        "additionalProperties": False,
    }
    if reduced_req:
        reduced_schema["required"] = reduced_req

    if has_forbidden_key(reduced_schema):
        raise ValueError("reduced schema still contains a forbidden key")

    op = Operation(
        name=op_name,
        description=desc,
        input_schema=reduced_schema,
        effect=False,
    )
    pin = tool_pin(tool)
    return RelayToolRecord(
        connection_name=connection_name,
        vendor_tool_name=raw_name,
        operation=op,
        vendor_input_schema=vendor_schema,
        params_by_exposed=params_by_exposed,
        read_only_hint=is_read_only_annotated(tool),
        listed=bool(listed),
        current_pin=pin,
        accepted_pin=accepted_pin,
        has_unsafe_parameter=has_unsafe_param,
    )


class ConnectionCatalog:
    """Per-connection tool catalog managing pins, read/write holds and re-lists."""

    def __init__(
        self,
        connection_name: str,
        tools: Sequence[Mapping[str, Any]],
        *,
        listed: bool,
    ) -> None:
        if not valid_connection_name(connection_name):
            raise ValueError("invalid connection_name")
        self._connection_name = connection_name
        self._listed = bool(listed)
        self._by_vendor_tool: dict[str, RelayToolRecord] = {}
        self._by_operation: dict[str, RelayToolRecord] = {}
        self._change_notes: list[ChangeNote] = []

        seen_ops: set[str] = set()
        for raw_tool in tools:
            pin = tool_pin(raw_tool)
            rec = build_tool_record(
                connection_name,
                raw_tool,
                listed=self._listed,
                accepted_pin=pin,
            )
            if rec.vendor_tool_name in self._by_vendor_tool or rec.operation.name in seen_ops:
                raise ValueError("duplicate or colliding vendor tool name")
            seen_ops.add(rec.operation.name)
            self._by_vendor_tool[rec.vendor_tool_name] = rec
            self._by_operation[rec.operation.name] = rec

    @property
    def connection_name(self) -> str:
        return self._connection_name

    @property
    def listed(self) -> bool:
        return self._listed

    @property
    def change_notes(self) -> list[ChangeNote]:
        return list(self._change_notes)

    def offered_records(self) -> list[RelayToolRecord]:
        return [
            rec
            for _, rec in sorted(self._by_operation.items())
            if rec.is_offered
        ]

    def offered_operations(self) -> dict[str, RelayToolRecord]:
        """Offered entries only; compatible with `core.mcp.CatalogProtocol`."""
        return {rec.operation.name: rec for rec in self.offered_records()}

    def held_tools(self) -> list[HeldTool]:
        out: list[HeldTool] = []
        for name, rec in sorted(self._by_vendor_tool.items()):
            reason = rec.held_reason
            if reason is not None:
                out.append(HeldTool(tool=name, reason=reason))
        return out

    def record_for_operation(self, operation_name: str) -> RelayToolRecord | None:
        return self._by_operation.get(operation_name)

    def record_for_vendor_tool(self, vendor_tool_name: str) -> RelayToolRecord | None:
        return self._by_vendor_tool.get(vendor_tool_name)

    def relist(self, new_tools: Sequence[Mapping[str, Any]]) -> list[ChangeNote]:
        """Update catalog from a fresh `tools/list` response and return new notes."""
        next_by_vendor: dict[str, RelayToolRecord] = {}
        next_by_op: dict[str, RelayToolRecord] = {}
        notes: list[ChangeNote] = []

        for raw_tool in new_tools:
            raw_name = raw_tool.get("name")
            if not isinstance(raw_name, str):
                raise ValueError("tool missing name")
            new_pin = tool_pin(raw_tool)
            old = self._by_vendor_tool.get(raw_name)

            if old is None:
                if self._listed:
                    accepted: str | None = new_pin
                    notes.append(
                        ChangeNote(
                            tool=raw_name,
                            kind="added",
                            previous_pin=None,
                            current_pin=new_pin,
                        )
                    )
                else:
                    accepted = None
            elif old.current_pin != new_pin:
                if self._listed:
                    accepted = new_pin
                    notes.append(
                        ChangeNote(
                            tool=raw_name,
                            kind="changed",
                            previous_pin=old.current_pin,
                            current_pin=new_pin,
                        )
                    )
                else:
                    accepted = old.accepted_pin if old.accepted_pin == new_pin else None
            else:
                accepted = old.accepted_pin

            rec = build_tool_record(
                self._connection_name,
                raw_tool,
                listed=self._listed,
                accepted_pin=accepted,
            )
            if rec.vendor_tool_name in next_by_vendor or rec.operation.name in next_by_op:
                raise ValueError("duplicate or colliding vendor tool name")
            next_by_vendor[rec.vendor_tool_name] = rec
            next_by_op[rec.operation.name] = rec

        for removed_name in sorted(set(self._by_vendor_tool) - set(next_by_vendor)):
            old_rec = self._by_vendor_tool[removed_name]
            if self._listed:
                notes.append(
                    ChangeNote(
                        tool=removed_name,
                        kind="removed",
                        previous_pin=old_rec.current_pin,
                        current_pin=None,
                    )
                )

        self._by_vendor_tool = next_by_vendor
        self._by_operation = next_by_op
        self._change_notes.extend(notes)
        return notes

    def approve_change(self, vendor_tool_name: str) -> RelayToolRecord:
        """Accept the current pin for `vendor_tool_name` (clears only `changed`, F-04)."""
        rec = self._by_vendor_tool.get(vendor_tool_name)
        if rec is None:
            raise KeyError("unknown tool")
        updated = RelayToolRecord(
            connection_name=rec.connection_name,
            vendor_tool_name=rec.vendor_tool_name,
            operation=rec.operation,
            vendor_input_schema=rec.vendor_input_schema,
            params_by_exposed=rec.params_by_exposed,
            read_only_hint=rec.read_only_hint,
            listed=rec.listed,
            current_pin=rec.current_pin,
            accepted_pin=rec.current_pin,
            has_unsafe_parameter=rec.has_unsafe_parameter,
        )
        self._by_vendor_tool[vendor_tool_name] = updated
        self._by_operation[updated.operation.name] = updated
        return updated


class RelayGatewayCatalog:
    """Aggregates offered read-only tools across connections for `core.mcp.Gateway`."""

    def __init__(self, catalogs: Sequence[ConnectionCatalog]) -> None:
        self._catalogs = list(catalogs)

    @property
    def operations(self) -> dict[str, RelayToolRecord]:
        merged: dict[str, RelayToolRecord] = {}
        for cat in self._catalogs:
            for name, rec in cat.offered_operations().items():
                if not rec.operation.effect and rec.is_offered:
                    merged[name] = rec
        return merged

    def entry(self, name: str) -> RelayToolRecord | None:
        return self.operations.get(name)

    def operation_names(self) -> frozenset[str]:
        return frozenset(self.operations)
