"""Pure server-side `tfw` command grammar parser and output shaper.

Inferred · CLI / command builder, 15 Dec 2026 (decisions A-31, A-32, A-33 in
`decisions.md`).
- Pure functions, standard library only, zero I/O, zero network, zero subprocesses.
- Tokenizes either an `argv` sequence or a single shell-quoted command string while
  strictly rejecting compound/shell syntax (pipes `|`, redirects `>`/`<`, `;`,
  `&`/`&&`, `||`, backticks, `$()`, `${}`, subshells `( )`, CR/LF/NUL).
- Maps provider-prefixed snake_case tool names from the caller's grant-filtered
  catalog to provider-first commands (`<provider> <resource> <verb>`, or
  `<provider> <verb>` for 2-segment names) with zero hard-coded tool names.
- Supports `tools`, `tools <provider>`, `<provider>` alone, `search <words>`,
  `<...> --help`, `call <tool> --json '{...}'`, `whoami`, `--fields a,b`, and
  `--max-chars N`.
- Ungranted providers never appear and return the exact same `"not available to you"`
  denial as unknown providers.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

TFW_TOOL_NAME = "tfw"
MAX_COMMAND_CHARS = 8192
MAX_COMMAND_TOKENS = 128
DEFAULT_SEARCH_LIMIT = 5
MAX_SUMMARY_CHARS = 96

_SHELL_OP_TOKENS: frozenset[str] = frozenset(
    {
        "|",
        "||",
        "&",
        "&&",
        ";",
        ";;",
        "<",
        "<<",
        "<<<",
        ">",
        ">>",
        ">|",
        ">&",
        "<&",
        "&>",
        "&>>",
        "2>&1",
        "1>&2",
    }
)
_UNQUOTED_FORBIDDEN_CHARS: frozenset[str] = frozenset("|&;><`()$")
_REDIRECT_TOKEN_RE = re.compile(r"^(?:[0-9]{0,2}[<>]{1,2}|&>|>&|<&).*$")
_SAFE_UNQUOTED_RE = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")
_BUILTIN_COMMANDS: frozenset[str] = frozenset({"tools", "search", "whoami", "call", "help"})


class CommandError(Exception):
    """Structured error raised when parsing or validating a `tfw` command fails."""

    def __init__(
        self,
        kind: str,
        message: str,
        *,
        code: str,
        tool_name: str | None = None,
        error_data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind  # "invalid" or "denied"
        self.message = message
        self.code = code
        self.tool_name = tool_name
        self.error_data = dict(error_data) if error_data is not None else None

    def __repr__(self) -> str:
        return f"CommandError(kind={self.kind!r}, code={self.code!r})"


_FIXED_PARSE_HINTS: dict[str, str] = {
    "invalid_command": "Pass a single `command` string. Run `tfw --help` for usage.",
    "command_too_long": "Shorten the command string. Run `tfw --help` for usage.",
    "too_many_tokens": "Pass fewer arguments. Run `tfw --help` for usage.",
    "shell_syntax_forbidden": "Run one tfw command at a time without shell operators.",
    "unterminated_quote": "Close all quoted strings and retry. Run `tfw --help` for usage.",
    "unterminated_escape": "Remove the trailing backslash and retry. Run `tfw --help` for usage.",
    "empty_query": "Pass at least one search word (`tfw search <words>`).",
    "invalid_limit": "Pass a positive integer to `--limit`.",
    "invalid_fields": "Pass comma-separated field names to `--fields`.",
    "invalid_max_chars": "Pass a positive integer to `--max-chars`.",
    "invalid_json": "Pass a valid JSON object to `--json`.",
    "invalid_argument": "Check argument types and values. Run `<command> --help` for inputs.",
    "unknown_option": "Unknown option. Run `<command> --help` for allowed fields.",
    "missing_argument": "Missing required argument. Run `<command> --help` for required fields.",
    "duplicate_argument": "Pass each argument at most once.",
    "unexpected_positional": "Unexpected positional argument. Run `<command> --help` for usage.",
    "unknown_command": "Unknown command. Run `tfw tools` to list available commands.",
}


# One answer for every unavailable operation: a tool that does not exist, a tool the caller is
# not granted, an ungranted provider, a stop, an unmapped caller. Identical on purpose, so a
# caller cannot tell "forbidden" from "nonexistent" (Lead, 16 Dec 2026).
UNAVAILABLE_ERROR_DATA: dict[str, str] = {
    "code": "unavailable_operation",
    "hint": "Not available to you. Run `tfw tools` to list your commands.",
}
MAX_HINT_COMMANDS = 25


def unavailable_error_data() -> dict[str, str]:
    """Return a fresh copy of the fixed `error.data` for every unavailable operation."""
    return dict(UNAVAILABLE_ERROR_DATA)


def safe_schema_error_data(
    input_schema: Mapping[str, Any],
    *,
    code: str = "invalid_argument",
    field: str | None = None,
    missing: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a user-text-free error.data hint containing only fixed text and schema field names."""
    raw_props = input_schema.get("properties")
    prop_map: Mapping[str, Any] = raw_props if isinstance(raw_props, Mapping) else {}
    fields = sorted(k for k in prop_map if isinstance(k, str))
    raw_req = input_schema.get("required")
    required = (
        [r for r in raw_req if isinstance(r, str) and r in prop_map]
        if isinstance(raw_req, list)
        else []
    )
    safe_missing = [m for m in missing if isinstance(m, str) and m in prop_map]
    safe_field = field if isinstance(field, str) and field in prop_map else None

    fields_csv = ", ".join(fields) if fields else "(none)"
    if code == "missing_argument" and safe_missing:
        hint = (
            f"Missing required field(s): {', '.join(safe_missing)}. Allowed fields: {fields_csv}."
        )
    elif code == "missing_argument" and safe_field:
        hint = f"Option for field `{safe_field}` requires a value. Allowed fields: {fields_csv}."
    elif code == "unknown_option":
        hint = f"Unknown option. Allowed fields: {fields_csv}."
    elif code == "duplicate_argument":
        if safe_field:
            hint = f"Duplicate argument for field `{safe_field}`. Allowed fields: {fields_csv}."
        else:
            hint = f"Duplicate argument. Allowed fields: {fields_csv}."
    elif code == "unexpected_positional":
        hint = f"Unexpected positional argument. Allowed fields: {fields_csv}."
    elif code == "invalid_json":
        hint = f"Pass a valid JSON object to `--json`. Allowed fields: {fields_csv}."
    elif safe_field:
        hint = f"Invalid value for field `{safe_field}`. Allowed fields: {fields_csv}."
    else:
        req_part = f" Required: {', '.join(required)}." if required else ""
        hint = f"Invalid arguments. Allowed fields: {fields_csv}.{req_part}"

    data: dict[str, Any] = {
        "code": code if code in _FIXED_PARSE_HINTS else "invalid_argument",
        "fields": fields,
        "required": required,
        "hint": hint,
    }
    if safe_field is not None:
        data["field"] = safe_field
    if safe_missing:
        data["missing"] = safe_missing
    return data


def safe_parse_error_data(exc: CommandError) -> dict[str, Any]:
    """Return a fixed, user-text-free `error.data` dict for a `CommandError`."""
    if exc.error_data is not None:
        return dict(exc.error_data)
    code = exc.code if exc.code in _FIXED_PARSE_HINTS else "invalid_command"
    return {
        "code": code,
        "hint": _FIXED_PARSE_HINTS[code],
    }


@dataclass(frozen=True)
class ParsedToolCall:
    """Result of parsing a `tfw` command that dispatches to a gateway tool."""

    tool_name: str
    arguments: dict[str, Any]
    fields: tuple[tuple[str, ...], ...] | None = None
    max_chars: int | None = None


@dataclass(frozen=True)
class DiscoveryResult:
    """Result of parsing a `tfw` discovery/help command (no broker dispatch)."""

    kind: str  # "help", "tools", "provider", "search"
    data: dict[str, Any] | None = None
    text: str | None = None

    def to_projection(self) -> dict[str, Any]:
        if self.data is not None:
            return dict(self.data)
        return {"help": self.text or ""}


# ---------------------------------------------------------------------------
# Strict JSON helpers (duplicate-key and non-finite constant rejection)
# ---------------------------------------------------------------------------


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate_json_key")
    return obj


def _reject_json_constant(_value: str) -> Any:
    raise ValueError("non_finite_json_constant")


def _parse_strict_json(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_unique_json_pairs,
        parse_constant=_reject_json_constant,
    )


# ---------------------------------------------------------------------------
# Strict shell-safe command tokenization and encoding (zero shell execution)
# ---------------------------------------------------------------------------


def _check_no_command_substitution(text: str) -> None:
    if "`" in text or "$(" in text or "${" in text:
        raise CommandError(
            "invalid",
            "Shell command substitution (`...`, $(), ${}) is forbidden.",
            code="shell_syntax_forbidden",
        )


def split_command(raw: str) -> list[str]:
    """Tokenize a single `tfw` command string with POSIX quoting; reject all shell operators."""
    if not isinstance(raw, str):
        raise CommandError("invalid", "Command must be a string.", code="invalid_command")
    if len(raw) > MAX_COMMAND_CHARS:
        raise CommandError("invalid", "Command exceeds length limit.", code="command_too_long")
    if "\x00" in raw or "\r" in raw or "\n" in raw:
        raise CommandError(
            "invalid",
            "Control characters and newlines are forbidden in commands.",
            code="shell_syntax_forbidden",
        )

    tokens: list[str] = []
    buf: list[str] = []
    in_token = False
    quote: str | None = None  # None, "'", '"'
    i = 0
    n = len(raw)

    while i < n:
        ch = raw[i]
        if quote is None:
            if ch in (" ", "\t"):
                if in_token:
                    tokens.append("".join(buf))
                    buf.clear()
                    in_token = False
                i += 1
                continue
            if ch in _UNQUOTED_FORBIDDEN_CHARS:
                raise CommandError(
                    "invalid",
                    "Compound or shell syntax (|, &, ;, >, <, `, $(), subshells) is forbidden.",
                    code="shell_syntax_forbidden",
                )
            if ch == "'":
                quote = "'"
                in_token = True
                i += 1
                continue
            if ch == '"':
                quote = '"'
                in_token = True
                i += 1
                continue
            if ch == "\\":
                if i + 1 >= n:
                    raise CommandError(
                        "invalid",
                        "Trailing backslash in command.",
                        code="unterminated_escape",
                    )
                nxt = raw[i + 1]
                if nxt in _UNQUOTED_FORBIDDEN_CHARS and nxt in ("`", "$"):
                    raise CommandError(
                        "invalid",
                        "Shell substitution syntax is forbidden.",
                        code="shell_syntax_forbidden",
                    )
                buf.append(nxt)
                in_token = True
                i += 2
                continue
            buf.append(ch)
            in_token = True
            i += 1
            continue

        if quote == "'":
            if ch == "'":
                quote = None
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        # Inside double quotes: forbid backticks, $(, and ${ even if quoted.
        if ch == '"':
            quote = None
            i += 1
            continue
        if ch == "`" or (ch == "$" and i + 1 < n and raw[i + 1] in ("(", "{")):
            raise CommandError(
                "invalid",
                "Shell command substitution inside quotes is forbidden.",
                code="shell_syntax_forbidden",
            )
        if ch == "\\":
            if i + 1 >= n:
                raise CommandError(
                    "invalid",
                    "Unterminated double-quoted string.",
                    code="unterminated_quote",
                )
            nxt = raw[i + 1]
            if nxt in ('"', "\\"):
                buf.append(nxt)
                i += 2
                continue
            buf.append("\\")
            buf.append(nxt)
            i += 2
            continue
        buf.append(ch)
        i += 1

    if quote is not None:
        raise CommandError(
            "invalid",
            "Unterminated quoted string in command.",
            code="unterminated_quote",
        )
    if in_token:
        tokens.append("".join(buf))
    if len(tokens) > MAX_COMMAND_TOKENS:
        raise CommandError("invalid", "Too many command arguments.", code="too_many_tokens")
    for tok in tokens:
        _check_no_command_substitution(tok)
    return tokens


def validate_argv(argv: Sequence[str]) -> list[str]:
    """Validate a pre-split argv sequence, rejecting shell operators and command substitution."""
    if isinstance(argv, (str, bytes, bytearray)):
        raise CommandError("invalid", "argv must be a sequence of strings.", code="invalid_command")
    tokens = list(argv)
    if len(tokens) > MAX_COMMAND_TOKENS:
        raise CommandError("invalid", "Too many command arguments.", code="too_many_tokens")
    total_len = 0
    for tok in tokens:
        if not isinstance(tok, str):
            raise CommandError(
                "invalid", "All command arguments must be strings.", code="invalid_command"
            )
        total_len += len(tok) + 1
        if total_len > MAX_COMMAND_CHARS:
            raise CommandError("invalid", "Command exceeds length limit.", code="command_too_long")
        if "\x00" in tok or "\r" in tok or "\n" in tok:
            raise CommandError(
                "invalid",
                "Control characters and newlines are forbidden in commands.",
                code="shell_syntax_forbidden",
            )
        if tok in _SHELL_OP_TOKENS or _REDIRECT_TOKEN_RE.fullmatch(tok):
            raise CommandError(
                "invalid",
                "Compound or shell syntax (|, &, ;, >, <, `, $()) is forbidden.",
                code="shell_syntax_forbidden",
            )
        _check_no_command_substitution(tok)
    return tokens


def encode_command_argv(argv: Sequence[str]) -> str:
    """Safely encode a validated argv list into a single POSIX-quoted `command` string."""
    tokens = validate_argv(argv)
    parts: list[str] = []
    for tok in tokens:
        if not tok:
            parts.append("''")
        elif _SAFE_UNQUOTED_RE.fullmatch(tok):
            parts.append(tok)
        elif "'" not in tok:
            parts.append(f"'{tok}'")
        else:
            # Escape single quotes using double-quoted segments (`"'"` between `'...'`).
            escaped = tok.replace("'", "'\"'\"'")
            parts.append(f"'{escaped}'")
    joined = " ".join(parts)
    if len(joined) > MAX_COMMAND_CHARS:
        raise CommandError("invalid", "Command exceeds length limit.", code="command_too_long")
    return joined


# ---------------------------------------------------------------------------
# Provider-first ToolCommandRegistry (`<provider> <resource> <verb>`)
# ---------------------------------------------------------------------------


def _one_line(text: Any) -> str:
    if not isinstance(text, str):
        return ""
    return " ".join(text.split())


def _clip_line(text: str, max_chars: int = MAX_SUMMARY_CHARS) -> str:
    line = _one_line(text)
    if len(line) <= max_chars:
        return line
    if max_chars <= 3:
        return line[:max_chars]
    cut = line[: max_chars - 3].rstrip()
    if " " in cut and len(cut) > max_chars // 2:
        cut = cut.rsplit(" ", 1)[0]
    return cut + "..."


def _detect_primary_arg(schema: Mapping[str, Any]) -> str | None:
    """Return the sole required scalar property name if unambiguous for positional CLI use."""
    props = schema.get("properties")
    req = schema.get("required")
    if not isinstance(props, Mapping) or not isinstance(req, list) or len(req) != 1:
        return None
    name = req[0]
    if not isinstance(name, str) or name not in props:
        return None
    prop_schema = props[name]
    if not isinstance(prop_schema, Mapping):
        return None
    if prop_schema.get("type", "string") in ("string", "integer", "number"):
        return name
    return None


@dataclass(frozen=True)
class ToolRoute:
    """One provider-first command route derived from a gateway MCP tool schema."""

    tool_name: str
    group: str
    path: tuple[str, ...]
    aliases: tuple[tuple[str, ...], ...]
    description: str
    input_schema: dict[str, Any]
    primary_arg: str | None

    @property
    def command(self) -> str:
        return " ".join(self.path)

    @property
    def display_command(self) -> str:
        if self.group:
            return f"tfw {self.group} {' '.join(self.path)}"
        return f"tfw {' '.join(self.path)}"

    @property
    def display_usage(self) -> str:
        if self.primary_arg:
            return f"{self.display_command} <{self.primary_arg}>"
        return self.display_command


class ToolCommandRegistry:
    """Maps snake_case tool names to provider-first `tfw <provider> <resource> <verb>` routes."""

    def __init__(self, tools: Sequence[Mapping[str, Any]]) -> None:
        self._routes: list[ToolRoute] = []
        self._by_tool: dict[str, ToolRoute] = {}
        self._groups: dict[str, list[ToolRoute]] = {}
        self._group_lookup: dict[str, dict[tuple[str, ...], ToolRoute]] = {}
        self._top_level: dict[str, ToolRoute] = {}
        self._build(tools)

    def _build(self, tools: Sequence[Mapping[str, Any]]) -> None:
        grouped_raw: dict[str, list[tuple[Mapping[str, Any], list[str]]]] = {}
        singles: list[Mapping[str, Any]] = []

        for tool in sorted(tools, key=lambda item: str(item.get("name", ""))):
            name = tool.get("name")
            if not isinstance(name, str) or not name or name == TFW_TOOL_NAME:
                continue
            parts = [p for p in name.split("_") if p]
            if len(parts) >= 2:
                grouped_raw.setdefault(parts[0], []).append((tool, parts[1:]))
            else:
                singles.append(tool)

        for group, items in sorted(grouped_raw.items()):
            group_routes: list[ToolRoute] = []
            lookup: dict[tuple[str, ...], ToolRoute] = {}
            for tool, rest in items:
                tool_name = str(tool["name"])
                schema = tool.get("inputSchema")
                schema_dict = dict(schema) if isinstance(schema, dict) else {"type": "object"}
                if len(rest) == 1:
                    path: tuple[str, ...] = (rest[0],)
                    aliases: list[tuple[str, ...]] = [(tool_name,)]
                elif len(rest) == 2:
                    path = (rest[0], rest[1])
                    aliases = [(f"{rest[0]}-{rest[1]}",), (tool_name,)]
                else:
                    path = ("-".join(rest[:-1]), rest[-1])
                    aliases = [tuple(rest), ("-".join(rest),), (tool_name,)]

                unique_aliases = tuple(dict.fromkeys(a for a in aliases if a != path))
                route = ToolRoute(
                    tool_name=tool_name,
                    group=group,
                    path=path,
                    aliases=unique_aliases,
                    description=_one_line(tool.get("description")),
                    input_schema=schema_dict,
                    primary_arg=_detect_primary_arg(schema_dict),
                )
                group_routes.append(route)
                self._routes.append(route)
                self._by_tool[tool_name] = route
                lookup[path] = route
                for alias in unique_aliases:
                    lookup.setdefault(alias, route)

            self._groups[group] = group_routes
            self._group_lookup[group] = lookup

        for tool in singles:
            tool_name = str(tool["name"])
            schema = tool.get("inputSchema")
            schema_dict = dict(schema) if isinstance(schema, dict) else {"type": "object"}
            route = ToolRoute(
                tool_name=tool_name,
                group="",
                path=(tool_name,),
                aliases=(),
                description=_one_line(tool.get("description")),
                input_schema=schema_dict,
                primary_arg=_detect_primary_arg(schema_dict),
            )
            self._routes.append(route)
            self._by_tool[tool_name] = route
            if tool_name not in _BUILTIN_COMMANDS:
                self._top_level[tool_name] = route

    @property
    def routes(self) -> list[ToolRoute]:
        return list(self._routes)

    def groups(self) -> list[str]:
        return sorted(self._groups)

    def routes_for_group(self, group: str) -> list[ToolRoute]:
        return list(self._groups.get(group, ()))

    def resolve_group(self, group: str, *tokens: str) -> ToolRoute | None:
        return self._group_lookup.get(group, {}).get(tuple(tokens))

    def match_group(
        self,
        group: str,
        tokens: Sequence[str],
    ) -> tuple[ToolRoute | None, list[str], list[ToolRoute]]:
        """Longest-prefix match `tokens` against `group`'s `<resource> <verb>` paths."""
        lookup = self._group_lookup.get(group, {})
        if not lookup:
            return None, list(tokens), []
        max_len = max(len(k) for k in lookup)
        leading: list[str] = []
        for tok in tokens:
            if tok.startswith("-"):
                break
            leading.append(tok)
            if len(leading) >= max_len:
                break

        for n in range(len(leading), 0, -1):
            candidate = tuple(leading[:n])
            if candidate in lookup:
                return lookup[candidate], list(tokens[n:]), []

        if leading:
            prefix = tuple(leading)
            partial = [
                r
                for r in self._groups.get(group, ())
                if len(r.path) > len(prefix) and r.path[: len(prefix)] == prefix
            ]
            if partial:
                return None, list(tokens[len(prefix) :]), partial

        return None, list(tokens), []

    def resolve_top_level(self, command: str) -> ToolRoute | None:
        return self._top_level.get(command)

    def by_tool_name(self, name: str) -> ToolRoute | None:
        return self._by_tool.get(name)

    def provider_counts(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for route in self._routes:
            provider = route.group or "other"
            counts[provider] = counts.get(provider, 0) + 1
        return {"providers": {k: counts[k] for k in sorted(counts)}}

    def provider_commands(
        self,
        provider: str,
        *,
        include_schemas: bool = False,
    ) -> dict[str, Any]:
        commands: list[dict[str, Any]] = []
        for route in self.routes_for_group(provider):
            entry: dict[str, Any] = {
                "command": route.display_usage,
                "tool": route.tool_name,
                "summary": _clip_line(route.description, MAX_SUMMARY_CHARS),
            }
            if include_schemas:
                entry["inputSchema"] = route.input_schema
            commands.append(entry)
        return {"provider": provider, "commands": commands}

    def tools_by_provider(
        self,
        *,
        long: bool = False,
        include_schemas: bool = False,
    ) -> dict[str, Any]:
        if not long and not include_schemas:
            return self.provider_counts()
        providers: dict[str, list[Any]] = {}
        for route in self._routes:
            provider = route.group or "other"
            entry: dict[str, Any] = {
                "command": route.display_usage,
                "name": route.tool_name,
                "description": _clip_line(route.description, MAX_SUMMARY_CHARS),
            }
            if include_schemas:
                entry["inputSchema"] = route.input_schema
            providers.setdefault(provider, []).append(entry)
        return {"providers": {k: providers[k] for k in sorted(providers)}}

    def search(
        self,
        query_words: Sequence[str],
        *,
        limit: int = DEFAULT_SEARCH_LIMIT,
    ) -> list[dict[str, str]]:
        raw_query = " ".join(query_words).strip().lower()
        tokens = re.findall(r"[a-z0-9]+", raw_query)
        if not tokens:
            raise CommandError(
                "invalid",
                "Search query must include at least one word.",
                code="empty_query",
            )
        if limit < 1:
            raise CommandError(
                "invalid",
                "--limit must be a positive integer.",
                code="invalid_limit",
            )

        scored: list[tuple[int, str, ToolRoute]] = []
        for route in self._routes:
            name_lower = route.tool_name.lower()
            cmd_lower = f"{route.group} {route.command}".strip().lower()
            desc_lower = route.description.lower()
            name_tokens = set(re.findall(r"[a-z0-9]+", f"{name_lower} {cmd_lower}"))
            desc_tokens = set(re.findall(r"[a-z0-9]+", desc_lower))

            score = 0
            if raw_query in (name_lower, cmd_lower):
                score += 100
            matched_words = 0
            for word in tokens:
                word_hit = False
                if word in name_tokens:
                    score += 30
                    word_hit = True
                elif word in name_lower or word in cmd_lower:
                    score += 15
                    word_hit = True
                if word in desc_tokens:
                    score += 10
                    word_hit = True
                elif word in desc_lower:
                    score += 5
                    word_hit = True
                if word_hit:
                    matched_words += 1
            if matched_words == len(tokens) and len(tokens) > 1:
                score += 25
            if score > 0:
                scored.append((score, route.tool_name, route))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            {
                "name": route.tool_name,
                "command": route.display_usage,
                "summary": _clip_line(route.description, MAX_SUMMARY_CHARS),
            }
            for _score, _name, route in scored[:limit]
        ]


# ---------------------------------------------------------------------------
# Output shaping (`--fields a,b` and `--max-chars N`)
# ---------------------------------------------------------------------------


def parse_fields_spec(raw: str) -> tuple[tuple[str, ...], ...]:
    if not isinstance(raw, str) or not raw.strip():
        raise CommandError(
            "invalid",
            "--fields must be a comma-separated list of field names.",
            code="invalid_fields",
        )
    paths: list[tuple[str, ...]] = []
    for item in raw.split(","):
        cleaned = item.strip()
        if not cleaned:
            raise CommandError(
                "invalid",
                "--fields contains an empty field name.",
                code="invalid_fields",
            )
        segments = tuple(cleaned.split("."))
        if any(not seg for seg in segments):
            raise CommandError(
                "invalid",
                f"Invalid field path `{cleaned}` in --fields.",
                code="invalid_fields",
            )
        if segments not in paths:
            paths.append(segments)
    return tuple(paths)


def parse_max_chars(raw: str) -> int:
    if not isinstance(raw, str) or not re.fullmatch(r"[0-9]+", raw.strip()):
        raise CommandError(
            "invalid",
            "--max-chars must be a positive integer.",
            code="invalid_max_chars",
        )
    value = int(raw.strip(), 10)
    if value < 1:
        raise CommandError(
            "invalid",
            "--max-chars must be a positive integer.",
            code="invalid_max_chars",
        )
    return value


def _pick_into(source: Any, segments: tuple[str, ...], target: dict[str, Any]) -> None:
    if not isinstance(source, Mapping):
        return
    head = segments[0]
    if head not in source:
        return
    val = source[head]
    if len(segments) == 1:
        target[head] = val
        return
    rest = segments[1:]
    if isinstance(val, Mapping):
        sub = target.get(head)
        if not isinstance(sub, dict):
            sub = {}
            target[head] = sub
        _pick_into(val, rest, sub)
    elif isinstance(val, list):
        existing = target.get(head)
        if not isinstance(existing, list) or len(existing) != len(val):
            existing = [{} for _ in val]
            target[head] = existing
        for idx, elem in enumerate(val):
            if isinstance(elem, Mapping) and isinstance(existing[idx], dict):
                _pick_into(elem, rest, existing[idx])


def pick_fields(data: Any, paths: Sequence[tuple[str, ...]]) -> Any:
    if not paths:
        return data
    if isinstance(data, list):
        return [pick_fields(item, paths) for item in data]
    if not isinstance(data, Mapping):
        return data
    out: dict[str, Any] = {}
    for segs in paths:
        _pick_into(data, segs, out)
    return out


def _compact_len(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":")))


def _shrink_value(obj: Any, *, str_limit: int, list_limit: int) -> Any:
    if isinstance(obj, str):
        if len(obj) <= str_limit:
            return obj
        if str_limit <= 3:
            return obj[:str_limit]
        return obj[: str_limit - 3] + "..."
    if isinstance(obj, list):
        return [
            _shrink_value(item, str_limit=str_limit, list_limit=list_limit)
            for item in obj[:list_limit]
        ]
    if isinstance(obj, dict):
        return {
            k: _shrink_value(v, str_limit=str_limit, list_limit=list_limit) for k, v in obj.items()
        }
    return obj


def _mark_truncated(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        out = dict(obj)
        out["_truncated"] = True
        return out
    return {"value": obj, "_truncated": True}


def _max_str_len(obj: Any) -> int:
    if isinstance(obj, str):
        return len(obj)
    if isinstance(obj, list):
        return max((_max_str_len(x) for x in obj), default=0)
    if isinstance(obj, dict):
        return max((_max_str_len(v) for v in obj.values()), default=0)
    return 0


def _max_list_len(obj: Any) -> int:
    if isinstance(obj, list):
        return max([len(obj)] + [_max_list_len(x) for x in obj])
    if isinstance(obj, dict):
        return max((_max_list_len(v) for v in obj.values()), default=0)
    return 0


def clip_projection(data: dict[str, Any], *, max_chars: int) -> dict[str, Any]:
    """Clip a dict projection so its compact JSON fits within `max_chars` (preserving readability)."""
    if _compact_len(data) <= max_chars:
        return dict(data)

    minimal: dict[str, Any] = {"_truncated": True}
    if max_chars < _compact_len(minimal):
        return {} if max_chars >= 2 else minimal

    max_list = _max_list_len(data)
    max_str = max(_max_str_len(data), 1)

    def _try_build(s_lim: int, l_lim: int) -> dict[str, Any] | None:
        cand = _mark_truncated(_shrink_value(data, str_limit=s_lim, list_limit=l_lim))
        return cand if _compact_len(cand) <= max_chars else None

    # Trim list length FIRST while keeping strings readable.
    best_list = max_list
    if max_list > 1:
        preferred_str = min(max_str, max(100, max_chars // 3))
        if _try_build(preferred_str, max_list) is None:
            lo_l, hi_l = 1, max_list
            found_l = 0
            while lo_l <= hi_l:
                mid_l = (lo_l + hi_l) // 2
                if _try_build(preferred_str, mid_l) is not None:
                    found_l = mid_l
                    lo_l = mid_l + 1
                else:
                    hi_l = mid_l - 1
            if found_l >= 1:
                best_list = found_l
            else:
                best_list = 1 if _try_build(0, 1) is not None else 0
    elif max_list == 1 and _try_build(0, 1) is None:
        best_list = 0

    lo_s, hi_s = 0, max_str
    best_obj: dict[str, Any] | None = None
    while lo_s <= hi_s:
        mid_s = (lo_s + hi_s) // 2
        attempt = _try_build(mid_s, best_list)
        if attempt is not None:
            best_obj = attempt
            lo_s = mid_s + 1
        else:
            hi_s = mid_s - 1

    if best_obj is not None:
        return best_obj

    kept: dict[str, Any] = {"_truncated": True}
    for k, v in data.items():
        trial = dict(kept)
        trial[k] = _shrink_value(v, str_limit=16, list_limit=1)
        if _compact_len(trial) <= max_chars:
            kept = trial
    return kept


def apply_output_shaping(
    projection: dict[str, Any],
    *,
    fields: Sequence[tuple[str, ...]] | None = None,
    max_chars: int | None = None,
) -> dict[str, Any]:
    """Apply `--fields` then `--max-chars` to a broker projection dict."""
    shaped: Any = pick_fields(projection, fields) if fields else dict(projection)
    if not isinstance(shaped, dict):
        shaped = {"value": shaped}
    if max_chars is not None:
        return clip_projection(shaped, max_chars=max_chars)
    return shaped


# ---------------------------------------------------------------------------
# Help text formatters and schema-driven argument parsing
# ---------------------------------------------------------------------------


def format_root_help(registry: ToolCommandRegistry) -> str:
    providers = ", ".join(registry.groups()) or "(none)"
    return (
        "Usage: tfw <provider> <resource> <verb> [arg] [--flag val]\n"
        f"Providers: {providers}\n"
        "Discovery: tfw tools | tfw <provider> | tfw tools <provider> | tfw search <words>\n"
        "Inputs:    tfw <provider> <resource> <verb> --help | tfw call <tool> --json '{...}'\n"
        "Output:    --fields a,b  --max-chars N\n"
    )


def format_group_help(group: str, routes: Sequence[ToolRoute]) -> str:
    lines = [f"Usage: tfw {group} <resource> <verb> [args] [options]", "", f"{group} commands:"]
    for route in routes:
        short = _clip_line(route.description, 80)
        lines.append(f"  {route.display_usage:<38} {short}")
    lines.extend(["", f"Run `tfw {group} <resource> <verb> --help` for inputs."])
    return "\n".join(lines) + "\n"


def format_route_help(route: ToolRoute) -> str:
    props = route.input_schema.get("properties")
    prop_map = props if isinstance(props, Mapping) else {}
    req_list = route.input_schema.get("required")
    req_set = {r for r in req_list if isinstance(r, str)} if isinstance(req_list, list) else set()

    pos = f" [{route.primary_arg}]" if route.primary_arg else ""
    lines = [
        f"Usage: {route.display_command}{pos} [options]",
        f"Tool:  {route.tool_name}",
    ]
    if route.description:
        lines.append(f"       {_clip_line(route.description, MAX_SUMMARY_CHARS)}")
    lines.append("")
    if prop_map:
        lines.append("Inputs:")
        for prop_name, raw_schema in prop_map.items():
            ps = raw_schema if isinstance(raw_schema, Mapping) else {}
            ptype = ps.get("type", "string")
            flag = "--" + prop_name.replace("_", "-")
            tags = [str(ptype)]
            if prop_name in req_set:
                tags.append("required")
            if prop_name == route.primary_arg:
                tags.append("or positional")
            if isinstance(ps.get("enum"), list):
                tags.append("choices: " + "|".join(str(x) for x in ps["enum"]))
            if isinstance(ps.get("minimum"), (int, float)) or isinstance(
                ps.get("maximum"), (int, float)
            ):
                lo = ps.get("minimum", "")
                hi = ps.get("maximum", "")
                tags.append(f"range: {lo}..{hi}")
            lines.append(f"  {flag:<22} ({', '.join(tags)})")
    else:
        lines.append("Inputs: (none)")
    lines.append("")
    lines.append("Options: --fields a,b  --max-chars N  --json OBJ  -h/--help")
    return "\n".join(lines) + "\n"


def _coerce_schema_value(prop_name: str, raw: str, prop_schema: Mapping[str, Any]) -> Any:
    prop_type = prop_schema.get("type", "string")
    if prop_type == "string":
        value: Any = raw
    elif prop_type == "integer":
        if not re.fullmatch(r"-?[0-9]+", raw.strip()):
            raise CommandError(
                "invalid",
                f"Argument `{prop_name}` must be an integer.",
                code="invalid_argument",
            )
        value = int(raw.strip(), 10)
    elif prop_type == "number":
        try:
            num = float(raw.strip())
        except ValueError:
            raise CommandError(
                "invalid",
                f"Argument `{prop_name}` must be a number.",
                code="invalid_argument",
            ) from None
        if not math.isfinite(num):
            raise CommandError(
                "invalid",
                f"Argument `{prop_name}` must be finite.",
                code="invalid_argument",
            )
        value = num
    elif prop_type == "boolean":
        low = raw.strip().lower()
        if low in ("true", "1", "yes"):
            value = True
        elif low in ("false", "0", "no"):
            value = False
        else:
            raise CommandError(
                "invalid",
                f"Argument `{prop_name}` must be true or false.",
                code="invalid_argument",
            )
    elif prop_type in ("object", "array"):
        try:
            parsed = _parse_strict_json(raw)
        except (ValueError, RecursionError):
            raise CommandError(
                "invalid",
                f"Argument `{prop_name}` must be valid JSON.",
                code="invalid_argument",
            ) from None
        expected_py = dict if prop_type == "object" else list
        if not isinstance(parsed, expected_py):
            raise CommandError(
                "invalid",
                f"Argument `{prop_name}` must be a JSON {prop_type}.",
                code="invalid_argument",
            )
        value = parsed
    else:
        value = raw

    enum_vals = prop_schema.get("enum")
    if isinstance(enum_vals, list) and value not in enum_vals:
        allowed = ", ".join(str(v) for v in enum_vals)
        raise CommandError(
            "invalid",
            f"Argument `{prop_name}` must be one of: {allowed}.",
            code="invalid_argument",
        )
    return value


def _parse_route_args(
    route: ToolRoute,
    argv: Sequence[str],
    *,
    base_fields: tuple[tuple[str, ...], ...] | None = None,
    base_max_chars: int | None = None,
) -> ParsedToolCall | DiscoveryResult:
    props = route.input_schema.get("properties")
    prop_map: Mapping[str, Any] = props if isinstance(props, Mapping) else {}
    req_raw = route.input_schema.get("required")
    required = [r for r in req_raw if isinstance(r, str)] if isinstance(req_raw, list) else []

    flag_to_prop: dict[str, str] = {}
    neg_flag_to_prop: dict[str, str] = {}
    for prop_name, raw_schema in prop_map.items():
        dashed = "--" + prop_name.replace("_", "-")
        flag_to_prop[dashed] = prop_name
        flag_to_prop["--" + prop_name] = prop_name
        ps = raw_schema if isinstance(raw_schema, Mapping) else {}
        if ps.get("type") == "boolean":
            neg_flag_to_prop["--no-" + prop_name.replace("_", "-")] = prop_name

    def _route_err(
        message: str,
        *,
        code: str,
        field: str | None = None,
        missing: Sequence[str] = (),
    ) -> CommandError:
        return CommandError(
            "invalid",
            message,
            code=code,
            tool_name=route.tool_name,
            error_data=safe_schema_error_data(
                route.input_schema,
                code=code,
                field=field,
                missing=missing,
            ),
        )

    def _coerce_for_route(prop_name: str, raw: str, ps: Mapping[str, Any]) -> Any:
        try:
            return _coerce_schema_value(prop_name, raw, ps)
        except CommandError as exc:
            raise _route_err(exc.message, code=exc.code, field=prop_name) from None

    fields = base_fields
    max_chars = base_max_chars
    raw_json: str | None = None
    arguments: dict[str, Any] = {}
    seen_props: set[str] = set()
    positionals: list[str] = []
    after_double_dash = False

    idx = 0
    tokens = list(argv)
    while idx < len(tokens):
        tok = tokens[idx]
        if not after_double_dash and tok == "--":
            after_double_dash = True
            idx += 1
            continue
        if not after_double_dash and tok in ("-h", "--help"):
            return DiscoveryResult(kind="help", text=format_route_help(route))
        if (
            not after_double_dash
            and "fields" not in prop_map
            and (tok == "--fields" or tok.startswith("--fields="))
        ):
            if tok == "--fields":
                if idx + 1 >= len(tokens):
                    raise CommandError(
                        "invalid", "--fields requires a value.", code="invalid_fields"
                    )
                fields = parse_fields_spec(tokens[idx + 1])
                idx += 2
            else:
                fields = parse_fields_spec(tok.split("=", 1)[1])
                idx += 1
            continue
        if (
            not after_double_dash
            and "max_chars" not in prop_map
            and (tok == "--max-chars" or tok.startswith("--max-chars="))
        ):
            if tok == "--max-chars":
                if idx + 1 >= len(tokens):
                    raise CommandError(
                        "invalid", "--max-chars requires a value.", code="invalid_max_chars"
                    )
                max_chars = parse_max_chars(tokens[idx + 1])
                idx += 2
            else:
                max_chars = parse_max_chars(tok.split("=", 1)[1])
                idx += 1
            continue
        if not after_double_dash and (tok == "--json" or tok.startswith("--json=")):
            if raw_json is not None:
                raise _route_err("Duplicate --json option.", code="duplicate_argument")
            if tok == "--json":
                if idx + 1 >= len(tokens):
                    raise _route_err("--json requires a value.", code="invalid_json")
                raw_json = tokens[idx + 1]
                idx += 2
            else:
                raw_json = tok.split("=", 1)[1]
                idx += 1
            continue

        if not after_double_dash and tok.startswith("--"):
            if "=" in tok:
                flag, inline_val = tok.split("=", 1)
                has_inline = True
            else:
                flag, inline_val = tok, None
                has_inline = False

            if flag in neg_flag_to_prop and not has_inline:
                prop_name = neg_flag_to_prop[flag]
                if prop_name in seen_props:
                    raise _route_err(
                        f"Duplicate option for `{prop_name}`.",
                        code="duplicate_argument",
                        field=prop_name,
                    )
                arguments[prop_name] = False
                seen_props.add(prop_name)
                idx += 1
                continue

            if flag not in flag_to_prop:
                raise _route_err(
                    f"Unknown option `{flag}` for `{route.display_command}`.",
                    code="unknown_option",
                )
            prop_name = flag_to_prop[flag]
            ps = prop_map[prop_name] if isinstance(prop_map[prop_name], Mapping) else {}
            ptype = ps.get("type", "string")

            if ptype == "boolean" and not has_inline:
                if prop_name in seen_props:
                    raise _route_err(
                        f"Duplicate option for `{prop_name}`.",
                        code="duplicate_argument",
                        field=prop_name,
                    )
                arguments[prop_name] = True
                seen_props.add(prop_name)
                idx += 1
                continue

            if has_inline:
                assert inline_val is not None
                raw_val = inline_val
                idx += 1
            else:
                if idx + 1 >= len(tokens):
                    raise _route_err(
                        f"Option `{flag}` requires a value.",
                        code="missing_argument",
                        field=prop_name,
                    )
                raw_val = tokens[idx + 1]
                idx += 2

            if ptype == "array" and not raw_val.lstrip().startswith("["):
                item_schema = ps.get("items") if isinstance(ps.get("items"), Mapping) else {}
                coerced_item = _coerce_for_route(prop_name, raw_val, item_schema)
                existing = arguments.setdefault(prop_name, [])
                if not isinstance(existing, list):
                    raise _route_err(
                        f"Duplicate option for `{prop_name}`.",
                        code="duplicate_argument",
                        field=prop_name,
                    )
                existing.append(coerced_item)
                seen_props.add(prop_name)
                continue

            if prop_name in seen_props:
                raise _route_err(
                    f"Duplicate option for `{prop_name}`.",
                    code="duplicate_argument",
                    field=prop_name,
                )
            arguments[prop_name] = _coerce_for_route(prop_name, raw_val, ps)
            seen_props.add(prop_name)
            continue

        if not after_double_dash and tok.startswith("-") and tok != "-":
            raise _route_err(
                f"Unknown option `{tok}` for `{route.display_command}`.",
                code="unknown_option",
            )

        positionals.append(tok)
        idx += 1

    if raw_json is not None:
        if arguments or positionals:
            raise _route_err(
                "Cannot combine --json with positional or flag arguments.",
                code="invalid_argument",
            )
        try:
            parsed = _parse_strict_json(raw_json)
        except (ValueError, RecursionError):
            raise _route_err("--json value must be valid JSON.", code="invalid_json") from None
        if not isinstance(parsed, dict):
            raise _route_err("--json value must be a JSON object.", code="invalid_json")
        return ParsedToolCall(
            tool_name=route.tool_name,
            arguments=parsed,
            fields=fields,
            max_chars=max_chars,
        )

    if positionals:
        if route.primary_arg is None or len(positionals) > 1:
            raise _route_err(
                f"Unexpected positional argument(s) for `{route.display_command}`.",
                code="unexpected_positional",
            )
        if route.primary_arg in seen_props:
            raise _route_err(
                f"Duplicate argument for `{route.primary_arg}`.",
                code="duplicate_argument",
                field=route.primary_arg,
            )
        ps = prop_map[route.primary_arg] if isinstance(prop_map[route.primary_arg], Mapping) else {}
        arguments[route.primary_arg] = _coerce_for_route(route.primary_arg, positionals[0], ps)
        seen_props.add(route.primary_arg)

    missing = [name for name in required if name not in arguments]
    if missing:
        missing_text = ", ".join(missing)
        hint_parts = [
            f"--{name.replace('_', '-')} <{prop_map.get(name, {}).get('type', 'string') if isinstance(prop_map.get(name), Mapping) else 'string'}>"
            for name in missing
        ]
        pos_hint = f" [{route.primary_arg}]" if route.primary_arg in missing else ""
        raise _route_err(
            f"Missing required argument(s) for `{route.display_command}`: {missing_text}. "
            f"Usage: {route.display_command}{pos_hint} {' '.join(hint_parts)}",
            code="missing_argument",
            missing=missing,
        )

    return ParsedToolCall(
        tool_name=route.tool_name,
        arguments=arguments,
        fields=fields,
        max_chars=max_chars,
    )


def _strip_prefix_shaping(
    tokens: Sequence[str],
) -> tuple[tuple[tuple[str, ...], ...] | None, int | None, list[str]]:
    fields: tuple[tuple[str, ...], ...] | None = None
    max_chars: int | None = None
    idx = 0
    items = list(tokens)
    while idx < len(items):
        tok = items[idx]
        if tok == "--fields" or tok.startswith("--fields="):
            if tok == "--fields":
                if idx + 1 >= len(items):
                    raise CommandError(
                        "invalid", "--fields requires a value.", code="invalid_fields"
                    )
                fields = parse_fields_spec(items[idx + 1])
                idx += 2
            else:
                fields = parse_fields_spec(tok.split("=", 1)[1])
                idx += 1
            continue
        if tok == "--max-chars" or tok.startswith("--max-chars="):
            if tok == "--max-chars":
                if idx + 1 >= len(items):
                    raise CommandError(
                        "invalid", "--max-chars requires a value.", code="invalid_max_chars"
                    )
                max_chars = parse_max_chars(items[idx + 1])
                idx += 2
            else:
                max_chars = parse_max_chars(tok.split("=", 1)[1])
                idx += 1
            continue
        break
    return fields, max_chars, items[idx:]


def parse_command(
    command: str | Sequence[str],
    tools: Sequence[Mapping[str, Any]],
) -> ParsedToolCall | DiscoveryResult:
    """Parse a `tfw` command string or argv list against the caller's grant-filtered tool list."""
    tokens = split_command(command) if isinstance(command, str) else validate_argv(command)
    if tokens and tokens[0] == TFW_TOOL_NAME:
        tokens = tokens[1:]

    registry = ToolCommandRegistry(tools)
    base_fields, base_max_chars, rest = _strip_prefix_shaping(tokens)

    if not rest or rest[0] in ("-h", "--help", "help"):
        return DiscoveryResult(kind="help", text=format_root_help(registry))

    head = rest[0]
    tail = rest[1:]

    if head == "tools":
        if any(t in ("-h", "--help") for t in tail):
            return DiscoveryResult(
                kind="help",
                text=(
                    "Usage: tfw tools [<provider>] [--long] [--schemas]\n"
                    "List granted providers with counts, or one provider's commands.\n"
                ),
            )
        long_mode = False
        include_schemas = False
        provider_filter: str | None = None
        for tok in tail:
            if tok == "--long":
                long_mode = True
            elif tok == "--schemas":
                include_schemas = True
            elif tok.startswith("-"):
                raise CommandError(
                    "invalid", f"Unknown option `{tok}` for `tools`.", code="unknown_option"
                )
            elif provider_filter is None:
                provider_filter = tok
            else:
                raise CommandError(
                    "invalid", f"Unexpected argument `{tok}` for `tools`.", code="invalid_argument"
                )
        if provider_filter is not None:
            if not registry.routes_for_group(provider_filter):
                raise CommandError(
                    "denied",
                    f"`{provider_filter}` is not available to you.",
                    code="not_available",
                )
            return DiscoveryResult(
                kind="provider",
                data=registry.provider_commands(provider_filter, include_schemas=include_schemas),
            )
        return DiscoveryResult(
            kind="tools",
            data=registry.tools_by_provider(long=long_mode, include_schemas=include_schemas),
        )

    if head == "search":
        if not tail or any(t in ("-h", "--help") for t in tail):
            return DiscoveryResult(
                kind="help",
                text="Usage: tfw search <words...> [--limit 5]\nRank authorized tools by name and description.\n",
            )
        limit = DEFAULT_SEARCH_LIMIT
        words: list[str] = []
        idx = 0
        while idx < len(tail):
            tok = tail[idx]
            if tok == "--limit":
                if idx + 1 >= len(tail):
                    raise CommandError("invalid", "--limit requires a value.", code="invalid_limit")
                raw_lim = tail[idx + 1]
                idx += 2
            elif tok.startswith("--limit="):
                raw_lim = tok.split("=", 1)[1]
                idx += 1
            elif tok.startswith("-"):
                raise CommandError(
                    "invalid", f"Unknown option `{tok}` for `search`.", code="unknown_option"
                )
            else:
                words.append(tok)
                idx += 1
                continue
            if not re.fullmatch(r"[0-9]+", raw_lim.strip()) or int(raw_lim.strip(), 10) < 1:
                raise CommandError(
                    "invalid", "--limit must be a positive integer.", code="invalid_limit"
                )
            limit = int(raw_lim.strip(), 10)
        return DiscoveryResult(kind="search", data={"tools": registry.search(words, limit=limit)})

    if head == "whoami":
        route = registry.by_tool_name("gateway_whoami")
        if route is None:
            raise CommandError("denied", "`whoami` is not available to you.", code="not_available")
        return _parse_route_args(
            route, tail, base_fields=base_fields, base_max_chars=base_max_chars
        )

    if head == "call":
        if not tail or tail[0] in ("-h", "--help"):
            return DiscoveryResult(
                kind="help",
                text="Usage: tfw call <tool_name> [--json '{...}'] [--fields a,b] [--max-chars N]\n",
            )
        tool_name = tail[0]
        call_rest = tail[1:]
        raw_json: str | None = None
        fields = base_fields
        max_chars = base_max_chars
        idx = 0
        while idx < len(call_rest):
            tok = call_rest[idx]
            if tok in ("-h", "--help"):
                matched = registry.by_tool_name(tool_name)
                if matched is not None:
                    return DiscoveryResult(kind="help", text=format_route_help(matched))
                return DiscoveryResult(
                    kind="help",
                    text="Usage: tfw call <tool_name> [--json '{...}'] [--fields a,b] [--max-chars N]\n",
                )
            if tok == "--json" or tok.startswith("--json="):
                if raw_json is not None:
                    raise CommandError(
                        "invalid", "Duplicate --json option.", code="duplicate_argument"
                    )
                if tok == "--json":
                    if idx + 1 >= len(call_rest):
                        raise CommandError(
                            "invalid", "--json requires a value.", code="invalid_json"
                        )
                    raw_json = call_rest[idx + 1]
                    idx += 2
                else:
                    raw_json = tok.split("=", 1)[1]
                    idx += 1
            elif tok == "--fields" or tok.startswith("--fields="):
                if tok == "--fields":
                    if idx + 1 >= len(call_rest):
                        raise CommandError(
                            "invalid", "--fields requires a value.", code="invalid_fields"
                        )
                    fields = parse_fields_spec(call_rest[idx + 1])
                    idx += 2
                else:
                    fields = parse_fields_spec(tok.split("=", 1)[1])
                    idx += 1
            elif tok == "--max-chars" or tok.startswith("--max-chars="):
                if tok == "--max-chars":
                    if idx + 1 >= len(call_rest):
                        raise CommandError(
                            "invalid", "--max-chars requires a value.", code="invalid_max_chars"
                        )
                    max_chars = parse_max_chars(call_rest[idx + 1])
                    idx += 2
                else:
                    max_chars = parse_max_chars(tok.split("=", 1)[1])
                    idx += 1
            else:
                raise CommandError(
                    "invalid", f"Unexpected argument `{tok}` for `call`.", code="invalid_argument"
                )
        call_args: dict[str, Any] = {}
        if raw_json is not None:
            try:
                parsed_json = _parse_strict_json(raw_json)
            except (ValueError, RecursionError):
                raise CommandError(
                    "invalid", "--json value must be valid JSON.", code="invalid_json"
                ) from None
            if not isinstance(parsed_json, dict):
                raise CommandError(
                    "invalid", "--json value must be a JSON object.", code="invalid_json"
                )
            call_args = parsed_json
        return ParsedToolCall(
            tool_name=tool_name,
            arguments=call_args,
            fields=fields,
            max_chars=max_chars,
        )

    # Provider-first dispatch (`<provider> [<resource> <verb>]`).
    group_routes = registry.routes_for_group(head)
    if group_routes:
        if not tail or all(t == "--schemas" for t in tail):
            return DiscoveryResult(
                kind="provider",
                data=registry.provider_commands(head, include_schemas=("--schemas" in tail)),
            )
        if tail[0] in ("-h", "--help"):
            return DiscoveryResult(kind="help", text=format_group_help(head, group_routes))

        route, route_argv, partial_routes = registry.match_group(head, tail)
        if route is not None:
            return _parse_route_args(
                route,
                route_argv,
                base_fields=base_fields,
                base_max_chars=base_max_chars,
            )
        if partial_routes:
            if any(t in ("-h", "--help") for t in route_argv):
                return DiscoveryResult(kind="help", text=format_group_help(head, partial_routes))
            if not route_argv:
                return DiscoveryResult(
                    kind="provider",
                    data={
                        "provider": head,
                        "commands": [
                            {
                                "command": r.display_usage,
                                "tool": r.tool_name,
                                "summary": _clip_line(r.description, MAX_SUMMARY_CHARS),
                            }
                            for r in partial_routes
                        ],
                    },
                )
        available = ", ".join(r.command for r in group_routes)
        # Name the caller's own commands under this provider. `group_routes` comes from the
        # caller's granted tools only, and `head` matched a granted group, so this reveals
        # nothing the caller could not already list with `tfw <provider>`.
        usages = [r.display_usage for r in group_routes]
        shown = usages[:MAX_HINT_COMMANDS]
        more = f" (+{len(usages) - len(shown)} more)" if len(usages) > len(shown) else ""
        raise CommandError(
            "invalid",
            f"Unknown command under `{head}` (available: {available}).",
            code="unknown_command",
            error_data={
                "code": "unknown_command",
                "hint": (
                    f"Unknown command under `{head}`. Yours: {'; '.join(shown)}{more}. "
                    f"Run `tfw {head} <command> --help` for inputs."
                ),
                "commands": shown,
            },
        )

    top_route = registry.resolve_top_level(head) or registry.by_tool_name(head)
    if top_route is not None:
        return _parse_route_args(
            top_route,
            tail,
            base_fields=base_fields,
            base_max_chars=base_max_chars,
        )

    raise CommandError("denied", f"`{head}` is not available to you.", code="not_available")
