"""Safe translation of vendor MCP tools to Licit operations, gating and pins.

Inferred · Builder E, 16 Dec 2026 (updated for fix round 1: H3, M5, M6, M7, M9).
- Turns vendor tool `<tool>` on connection `<conn>` into `<conn>_<normalized_tool>`.
- Produces a reduced input schema accepted by `connectors.base.check_arguments`:
  `string`, `integer` and `boolean` (including nullable forms) pass through without
  `pattern`, with explicit `maxLength` (8192) and bounded, control-char-free `enum`
  lists (M6); `array`, `object`, `number` and composite schemas become JSON-text
  `string` fields parsed and checked against the vendor's original schema (without
  running vendor regexes, M7) and scanned recursively for non-renamable forbidden
  argument keys (H3).
- Holds any tool whose top-level or nested schema names a non-renamable member of
  `core.mcp.FORBIDDEN_ARG_KEYS` with reason `unsafe_parameter` (H3).
- Holds any odd, unhandleable or colliding tool with reason `unsupported` while
  keeping the rest of the connection working, and holds every tool on a connection
  when a `relist` fails until a subsequent `relist` succeeds (M5).
- Serializes and restores pinned tool catalogs strictly from disk without
  re-learning pins from the vendor server (M9).
"""

from __future__ import annotations

import copy
import hashlib
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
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
MAX_ENUM_ITEMS = 50
MAX_ENUM_STR_LEN = 64
MAX_PROPERTIES_PER_TOOL = 128
MAX_REDUCED_SCHEMA_BYTES = 32 * 1024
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
    {
        "needs_approvals",
        "unlisted_vendor",
        "changed",
        "unsafe_parameter",
        "unsupported",
        "relist_failed",
    }
)
ALLOW_CHOICES = frozenset({"read", "all"})
_VENDOR_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_SAFE_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
_PIN_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


# ------------------------------------------------------- Description & pins


def sanitize_vendor_text(raw: Any, *, max_chars: int = MAX_VENDOR_DESC_CHARS) -> str:
    """Strip control and line-separator characters, collapse whitespace, clip and tag."""
    if not isinstance(raw, str):
        cleaned = ""
    else:
        chars: list[str] = []
        for ch in raw:
            cat = unicodedata.category(ch)
            if ch in ("\n", "\r", "\t", "\u2028", "\u2029", "\x85") or cat in ("Zl", "Zp"):
                chars.append(" ")
            elif cat.startswith("C"):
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


def _sanitize_held_tool_label(raw_name: Any, fallback_index: int = 0) -> str:
    if isinstance(raw_name, str):
        chars = [
            ch
            for ch in raw_name.strip()
            if 0x20 <= ord(ch) <= 0x7E
            and not unicodedata.category(ch).startswith("C")
        ]
        cleaned = "".join(chars).strip()[:128]
        if cleaned:
            return cleaned
    return f"<invalid_tool_{fallback_index}>"


def _canonical_tool_dict(tool: Mapping[str, Any]) -> dict[str, Any]:
    input_schema = tool.get("inputSchema")
    annotations = tool.get("annotations")
    return {
        "name": tool.get("name") if isinstance(tool.get("name"), str) else "",
        "description": tool.get("description") if isinstance(tool.get("description"), str) else "",
        "inputSchema": copy.deepcopy(dict(input_schema))
        if isinstance(input_schema, Mapping)
        else {},
        "annotations": copy.deepcopy(dict(annotations))
        if isinstance(annotations, Mapping)
        else {},
    }


def tool_pin(tool: Mapping[str, Any]) -> str:
    """SHA-256 hex digest over canonical `{name, description, inputSchema, annotations}`."""
    return hashlib.sha256(canonical_json(_canonical_tool_dict(tool))).hexdigest()


def is_read_only_annotated(tool: Mapping[str, Any]) -> bool:
    """True only when `tool["annotations"]["readOnlyHint"]` is literally `True`."""
    annotations = tool.get("annotations")
    return isinstance(annotations, Mapping) and annotations.get("readOnlyHint") is True


# ----------------------------------------- Forbidden & unsafe key detection


def _is_unsafe_forbidden_name(name: str) -> bool:
    raw_low = name.strip().lower()
    norm_key = raw_low.replace("-", "_")
    in_forbidden = raw_low in FORBIDDEN_ARG_KEYS or norm_key in FORBIDDEN_ARG_KEYS
    if not in_forbidden:
        return False
    in_renamable = raw_low in RENAMABLE_FORBIDDEN_KEYS or norm_key in RENAMABLE_FORBIDDEN_KEYS
    return not in_renamable


def has_unsafe_forbidden_key(obj: Any) -> bool:
    """True if `obj` contains any non-renamable `FORBIDDEN_ARG_KEYS` key at any depth (H3)."""
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, Mapping):
            for key, val in current.items():
                if isinstance(key, str) and _is_unsafe_forbidden_name(key):
                    return True
                stack.append(val)
        elif isinstance(current, list):
            stack.extend(current)
    return False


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
    """Return `(exposed_name_or_none, is_unsafe_forbidden_param)` per F-09 / H3."""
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


def _is_clean_enum_string(val: Any, max_len: int) -> bool:
    """True only for bounded single-line strings with no control or format chars (M6)."""
    if not isinstance(val, str):
        return False
    cap = min(max_len, MAX_ENUM_STR_LEN)
    if not (1 <= len(val) <= cap):
        return False
    for ch in val:
        cat = unicodedata.category(ch)
        if (
            ch in ("\n", "\r", "\t", "\u2028", "\u2029", "\x85")
            or cat.startswith("C")
            or cat in ("Zl", "Zp")
        ):
            return False
    return True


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
        spec: dict[str, Any] = {"type": "string", "maxLength": max_len}
        enum_vals = effective_spec.get("enum")
        if isinstance(enum_vals, list):
            str_enums = [v for v in enum_vals if v is not None] if allows_null else list(enum_vals)
            # M6: Cap enum count and per-item length, and drop enum if any item is dirty.
            if (
                1 <= len(str_enums) <= MAX_ENUM_ITEMS
                and all(_is_clean_enum_string(v, max_len) for v in str_enums)
            ):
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
            if (
                1 <= len(int_enums) <= MAX_ENUM_ITEMS
                and all(type(v) is int and lo <= v <= hi for v in int_enums)
            ):
                spec["enum"] = int_enums
        return spec, False, allows_null

    if scalar_kind == "boolean":
        spec = {"type": "boolean"}
        enum_vals = effective_spec.get("enum")
        if isinstance(enum_vals, list):
            bool_enums = (
                [v for v in enum_vals if v is not None] if allows_null else list(enum_vals)
            )
            if 1 <= len(bool_enums) <= 2 and all(type(v) is bool for v in bool_enums):
                spec["enum"] = bool_enums
        return spec, False, allows_null

    return {"type": "string", "maxLength": DEFAULT_PARAM_MAX_LEN}, True, False


def validate_against_vendor_schema(
    value: Any,
    schema: Mapping[str, Any],
    *,
    depth: int = 0,
) -> None:
    """Validate `value` against the vendor's original JSON Schema (without regexes, M7)."""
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
        # M7: Never execute vendor `pattern` regexes in the relay.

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
    is_unsupported: bool = False
    raw_tool: dict[str, Any] | None = None
    # A server the owner connected themselves (from the console): its own
    # `readOnlyHint` counts even when the vendor is not on the packaged list.
    owner_added: bool = False
    # "read": only read-only tools are offered. "all": the owner chose to offer every
    # tool of this connection, including ones that change things.
    allow: str = "read"

    def __post_init__(self) -> None:
        if self.operation.effect:
            raise ValueError("relay operations must never set effect=True")
        if self.allow not in ALLOW_CHOICES:
            raise ValueError("allow must be 'read' or 'all'")

    @property
    def provider(self) -> str:
        return self.connection_name

    @property
    def pin_matches(self) -> bool:
        return self.accepted_pin is not None and self.current_pin == self.accepted_pin

    @property
    def held_reason(self) -> str | None:
        if self.is_unsupported:
            return "unsupported"
        if not self.pin_matches:
            return "changed"
        if not self.listed and not self.owner_added:
            return "unlisted_vendor"
        if self.has_unsafe_parameter:
            return "unsafe_parameter"
        if not self.read_only_hint and self.allow != "all":
            return "needs_approvals"
        return None

    @property
    def is_offered(self) -> bool:
        return (
            not self.is_unsupported
            and self.held_reason is None
            and (self.listed or self.owner_added)
            and (self.read_only_hint or self.allow == "all")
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
        if self.is_unsupported or self.has_unsafe_parameter:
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
                # H3: Reject non-renamable forbidden argument names at any JSON depth.
                if has_unsafe_forbidden_key(decoded):
                    raise Invalid()
                val = decoded
            else:
                val = raw_val
            validate_against_vendor_schema(val, mapping.vendor_schema)
            vendor_args[mapping.vendor_name] = val

        for mapping in self.params_by_exposed.values():
            if (
                mapping.vendor_required
                and mapping.allows_null
                and mapping.vendor_name not in vendor_args
            ):
                vendor_args[mapping.vendor_name] = None

        validate_against_vendor_schema(vendor_args, self.vendor_input_schema)
        return vendor_args


def _build_unsupported_record(
    connection_name: str,
    tool: Mapping[str, Any],
    *,
    listed: bool,
    accepted_pin: str | None,
    fallback_index: int = 0,
) -> RelayToolRecord:
    label = _sanitize_held_tool_label(tool.get("name"), fallback_index)
    desc = sanitize_vendor_text(tool.get("description"))
    try:
        pin_doc = _canonical_tool_dict(tool)
        pin = hashlib.sha256(canonical_json(pin_doc)).hexdigest()
    except (TypeError, ValueError):
        pin_doc = {"name": label, "description": "", "inputSchema": {}, "annotations": {}}
        pin = hashlib.sha256(canonical_json(pin_doc)).hexdigest()

    placeholder_op = Operation(
        name=f"{connection_name}_unsupported_{fallback_index}",
        description=desc,
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        effect=False,
    )
    return RelayToolRecord(
        connection_name=connection_name,
        vendor_tool_name=label,
        operation=placeholder_op,
        vendor_input_schema={"type": "object", "properties": {}},
        params_by_exposed={},
        read_only_hint=is_read_only_annotated(tool),
        listed=bool(listed),
        current_pin=pin,
        accepted_pin=accepted_pin,
        has_unsafe_parameter=False,
        is_unsupported=True,
        raw_tool=pin_doc,
    )


def build_tool_record(
    connection_name: str,
    tool: Mapping[str, Any],
    *,
    listed: bool,
    accepted_pin: str | None,
    fallback_index: int = 0,
) -> RelayToolRecord:
    """Translate one raw vendor MCP tool dict into a `RelayToolRecord` (M5-safe)."""
    if not valid_connection_name(connection_name):
        raise ValueError("invalid connection name")
    if not isinstance(tool, Mapping):
        return _build_unsupported_record(
            connection_name,
            {},
            listed=listed,
            accepted_pin=accepted_pin,
            fallback_index=fallback_index,
        )

    try:
        pin_doc = _canonical_tool_dict(tool)
        pin = hashlib.sha256(canonical_json(pin_doc)).hexdigest()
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

        if vendor_schema.get("type", "object") != "object":
            raise ValueError("tool top-level inputSchema must have type 'object'")
        vendor_schema.setdefault("type", "object")

        nested_unsafe, has_ref = _schema_inspects_ref_or_unsafe(vendor_schema)
        if has_ref:
            raise ValueError("unresolved $ref in tool schema")

        raw_props = vendor_schema.get("properties")
        if raw_props is None:
            prop_map: Mapping[str, Any] = {}
        elif isinstance(raw_props, Mapping):
            prop_map = raw_props
        else:
            raise ValueError("tool properties must be a mapping")

        if len(prop_map) > MAX_PROPERTIES_PER_TOOL:
            raise ValueError("too many tool properties")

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
        has_unsafe_param = nested_unsafe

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
        rec = RelayToolRecord(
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
            is_unsupported=False,
            raw_tool=pin_doc,
        )
        if len(canonical_json(rec.mcp_schema())) > MAX_REDUCED_SCHEMA_BYTES:
            raise ValueError("reduced schema exceeds byte limit")
        return rec
    except (ValueError, TypeError):
        return _build_unsupported_record(
            connection_name,
            tool,
            listed=listed,
            accepted_pin=accepted_pin,
            fallback_index=fallback_index,
        )


def _schema_inspects_ref_or_unsafe(schema: Mapping[str, Any]) -> tuple[bool, bool]:
    """Walk a JSON Schema iteratively; return `(has_unsafe_param, has_unsupported_ref)`."""
    has_unsafe = False
    has_ref = False
    stack: list[tuple[Any, int]] = [(schema, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_SCHEMA_DEPTH + 4:
            return has_unsafe, True
        if not isinstance(node, Mapping):
            continue
        if "$ref" in node:
            has_ref = True
        props = node.get("properties")
        if isinstance(props, Mapping):
            for prop_name, sub_spec in props.items():
                if not isinstance(prop_name, str):
                    has_ref = True
                    continue
                if depth > 0 and _is_unsafe_forbidden_name(prop_name):
                    has_unsafe = True
                stack.append((sub_spec, depth + 1))
        for map_key in ("patternProperties", "$defs", "definitions"):
            sub_map = node.get(map_key)
            if isinstance(sub_map, Mapping):
                for sub_spec in sub_map.values():
                    stack.append((sub_spec, depth + 1))
        for single_key in ("additionalProperties", "items", "not"):
            sub = node.get(single_key)
            if isinstance(sub, Mapping):
                stack.append((sub, depth + 1))
        for list_key in ("anyOf", "oneOf", "allOf", "prefixItems"):
            branches = node.get(list_key)
            if isinstance(branches, list):
                for br in branches:
                    stack.append((br, depth + 1))
    return has_unsafe, has_ref


def _assemble_records(
    connection_name: str,
    items: Sequence[tuple[Mapping[str, Any], str | None]],
    *,
    listed: bool,
    owner_added: bool = False,
    allow: str = "read",
) -> tuple[dict[str, RelayToolRecord], dict[str, RelayToolRecord]]:
    """Build records, holding colliding raw names or operation names as `unsupported` (M5)."""
    built: list[RelayToolRecord] = []
    raw_counts: dict[str, int] = {}
    op_counts: dict[str, int] = {}

    for idx, (raw_tool, accepted_pin) in enumerate(items):
        rec = build_tool_record(
            connection_name,
            raw_tool,
            listed=listed,
            accepted_pin=accepted_pin,
            fallback_index=idx,
        )
        rec = replace(rec, owner_added=bool(owner_added), allow=allow)
        built.append(rec)
        raw_counts[rec.vendor_tool_name] = raw_counts.get(rec.vendor_tool_name, 0) + 1
        if not rec.is_unsupported:
            op_counts[rec.operation.name] = op_counts.get(rec.operation.name, 0) + 1

    by_vendor: dict[str, RelayToolRecord] = {}
    by_op: dict[str, RelayToolRecord] = {}
    for idx, rec in enumerate(built):
        if raw_counts[rec.vendor_tool_name] > 1 or (
            not rec.is_unsupported and op_counts.get(rec.operation.name, 0) > 1
        ):
            demoted = replace(
                rec,
                is_unsupported=True,
                operation=Operation(
                    name=f"{connection_name}_collision_{idx}",
                    description=rec.operation.description,
                    input_schema={
                        "type": "object",
                        "properties": {},
                        "additionalProperties": False,
                    },
                    effect=False,
                ),
            )
            by_vendor.setdefault(demoted.vendor_tool_name, demoted)
        else:
            by_vendor[rec.vendor_tool_name] = rec
            if not rec.is_unsupported:
                by_op[rec.operation.name] = rec

    return by_vendor, by_op


class ConnectionCatalog:
    """Per-connection tool catalog managing pins, read/write holds and re-lists."""

    def __init__(
        self,
        connection_name: str,
        tools: Sequence[Mapping[str, Any]],
        *,
        listed: bool,
        owner_added: bool = False,
        allow: str = "read",
    ) -> None:
        if not valid_connection_name(connection_name):
            raise ValueError("invalid connection_name")
        if allow not in ALLOW_CHOICES:
            raise ValueError("allow must be 'read' or 'all'")
        self._connection_name = connection_name
        self._listed = bool(listed)
        self._owner_added = bool(owner_added)
        self._allow = allow
        self._relist_failed = False
        self._change_notes: list[ChangeNote] = []

        items: list[tuple[Mapping[str, Any], str | None]] = []
        for raw_tool in tools:
            try:
                pin = tool_pin(raw_tool) if isinstance(raw_tool, Mapping) else None
            except (TypeError, ValueError):
                pin = None
            items.append((raw_tool, pin))

        self._by_vendor_tool, self._by_operation = _assemble_records(
            connection_name, items, listed=self._listed,
            owner_added=self._owner_added, allow=self._allow,
        )

    @classmethod
    def from_persisted(
        cls,
        connection_name: str,
        persisted_tools: Sequence[Mapping[str, Any]],
        *,
        listed: bool,
        relist_failed: bool = False,
        owner_added: bool = False,
        allow: str = "read",
    ) -> ConnectionCatalog:
        """Restore a catalog strictly from saved tool records and accepted pins (M9)."""
        if not valid_connection_name(connection_name):
            raise ValueError("invalid connection_name")
        if not isinstance(relist_failed, bool):
            raise ValueError("relist_failed must be a bool")
        if allow not in ALLOW_CHOICES or not isinstance(owner_added, bool):
            raise ValueError("invalid persisted allow or owner_added")

        items: list[tuple[Mapping[str, Any], str | None]] = []
        for entry in persisted_tools:
            if not isinstance(entry, Mapping):
                raise ValueError("malformed persisted tool entry")
            raw_tool = entry.get("tool")
            cur_pin = entry.get("current_pin")
            acc_pin = entry.get("accepted_pin")
            if not isinstance(raw_tool, Mapping):
                raise ValueError("persisted tool must be a mapping")
            if not isinstance(cur_pin, str) or _PIN_HEX_RE.fullmatch(cur_pin) is None:
                raise ValueError("invalid persisted current_pin")
            if acc_pin is not None and (
                not isinstance(acc_pin, str) or _PIN_HEX_RE.fullmatch(acc_pin) is None
            ):
                raise ValueError("invalid persisted accepted_pin")
            if tool_pin(raw_tool) != cur_pin:
                raise ValueError("persisted tool pin mismatch")
            items.append((raw_tool, acc_pin))

        obj = cls.__new__(cls)
        obj._connection_name = connection_name
        obj._listed = bool(listed)
        obj._owner_added = owner_added
        obj._allow = allow
        obj._relist_failed = relist_failed
        obj._change_notes = []
        obj._by_vendor_tool, obj._by_operation = _assemble_records(
            connection_name, items, listed=obj._listed,
            owner_added=obj._owner_added, allow=obj._allow,
        )
        return obj

    def to_persisted(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for _, rec in sorted(self._by_vendor_tool.items()):
            raw_doc = (
                copy.deepcopy(rec.raw_tool)
                if isinstance(rec.raw_tool, dict)
                else {
                    "name": rec.vendor_tool_name,
                    "description": "",
                    "inputSchema": {},
                    "annotations": {},
                }
            )
            out.append(
                {
                    "tool": raw_doc,
                    "current_pin": rec.current_pin,
                    "accepted_pin": rec.accepted_pin,
                }
            )
        return out

    @property
    def connection_name(self) -> str:
        return self._connection_name

    @property
    def listed(self) -> bool:
        return self._listed

    @property
    def relist_failed(self) -> bool:
        return self._relist_failed

    @property
    def owner_added(self) -> bool:
        return self._owner_added

    @property
    def allow(self) -> str:
        return self._allow

    def set_allow(self, allow: str) -> None:
        """Offer read-only tools only (`read`) or every tool (`all`). Pins still apply."""
        if allow not in ALLOW_CHOICES:
            raise ValueError("allow must be 'read' or 'all'")
        self._allow = allow
        self._by_vendor_tool = {
            k: replace(rec, allow=allow) for k, rec in self._by_vendor_tool.items()
        }
        self._by_operation = {
            k: replace(rec, allow=allow) for k, rec in self._by_operation.items()
        }

    @property
    def change_notes(self) -> list[ChangeNote]:
        return list(self._change_notes)

    def mark_relist_failed(self) -> None:
        """Hold every tool on this connection until a future `relist` succeeds (M5)."""
        self._relist_failed = True

    def offered_records(self) -> list[RelayToolRecord]:
        if self._relist_failed:
            return []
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
            if self._relist_failed and reason is None:
                reason = "relist_failed"
            if reason is not None:
                out.append(HeldTool(tool=name, reason=reason))
        return out

    def record_for_operation(self, operation_name: str) -> RelayToolRecord | None:
        if self._relist_failed:
            return None
        return self._by_operation.get(operation_name)

    def record_for_vendor_tool(self, vendor_tool_name: str) -> RelayToolRecord | None:
        return self._by_vendor_tool.get(vendor_tool_name)

    def relist(self, new_tools: Sequence[Mapping[str, Any]]) -> list[ChangeNote]:
        """Update catalog from a fresh `tools/list` response and return new notes."""
        items: list[tuple[Mapping[str, Any], str | None]] = []
        notes: list[ChangeNote] = []
        seen_names: set[str] = set()

        for raw_tool in new_tools:
            if not isinstance(raw_tool, Mapping):
                items.append(({}, None))
                continue
            raw_name = raw_tool.get("name")
            try:
                new_pin = tool_pin(raw_tool)
            except (TypeError, ValueError):
                items.append((raw_tool, None))
                continue

            if not isinstance(raw_name, str) or not raw_name:
                items.append((raw_tool, new_pin if self._listed else None))
                continue

            seen_names.add(raw_name)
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

            items.append((raw_tool, accepted))

        next_by_vendor, next_by_op = _assemble_records(
            self._connection_name, items, listed=self._listed,
            owner_added=self._owner_added, allow=self._allow,
        )

        for removed_name in sorted(set(self._by_vendor_tool) - seen_names):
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
        self._relist_failed = False
        self._change_notes.extend(notes)
        return notes

    def approve_change(self, vendor_tool_name: str) -> RelayToolRecord:
        """Accept the current pin for `vendor_tool_name` (clears only `changed`, F-04)."""
        rec = self._by_vendor_tool.get(vendor_tool_name)
        if rec is None:
            raise KeyError("unknown tool")
        updated = replace(rec, accepted_pin=rec.current_pin)
        self._by_vendor_tool[vendor_tool_name] = updated
        if not updated.is_unsupported and updated.operation.name in self._by_operation:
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
