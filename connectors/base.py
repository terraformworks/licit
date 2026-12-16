"""The contract every provider connector follows. First slice: reads only.

Verified · Alex, 12-13 Dec 2026 (A-12, A-14). Agents use keys but never read
them, and every provider call goes through the company gateway.

Inferred · Lead, 14 Dec 2026. Rules for every connector in this package:
- It runs only inside the broker process, never in an agent's process.
- It never sees, returns, logs or stores a credential. The transport adds it
  from the broker's own environment (injected by `doppler run`) at send time.
- The gateway decides who may call an operation. The connector checks again
  that every resource it touches sits inside the caller's grant.
- It returns a small projection of fields, never a raw provider payload.
- It uses the Python standard library only.
"""

import base64
import binascii
import hashlib
import hmac
import http.client
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

MAX_TEXT = 20_000
MAX_RESPONSE = 8 * 1024 * 1024


class Denied(Exception):
    """Outside the grant, wrong workspace or unknown resource. Say nothing more."""


class Unavailable(Exception):
    """Missing credential, provider error, timeout or unexpected response."""


class Invalid(Exception):
    """Arguments do not match the operation's schema."""


@dataclass(frozen=True)
class Operation:
    name: str
    description: str
    input_schema: dict
    effect: bool = False  # True would change provider state. None in the first slice.
    # List and admit only when the caller's grant holds one of these resources.
    # None means any grant for the provider (lead architect, R6, 15 Dec 2026).
    requires_any: frozenset[str] | None = None


def granted_operation(operation: "Operation", grant: "Grant") -> bool:
    """True when `grant` lets the caller see and call `operation` (before the connector's own checks)."""
    if operation.requires_any is None:
        return True
    return bool(operation.requires_any & grant.resources)


@dataclass(frozen=True)
class Grant:
    """What one caller may touch through one connector. Set by the gateway, never the caller."""

    principal: str  # for example "alex" or "vision-alex"
    provider: str  # "linear", "notion" or "granola"
    workspace: str  # expected provider workspace or organization id
    resources: frozenset  # Linear team ids, Notion root page ids or Granola space ids

    def __post_init__(self):
        # A plain string here would widen by substring ("BLDX" contains "LD").
        if not all(isinstance(v, str) for v in (self.principal, self.provider, self.workspace)):
            raise TypeError("grant fields must be strings")
        if not isinstance(self.resources, frozenset):
            raise TypeError("grant resources must be a frozenset")
        if not all(isinstance(r, str) and r for r in self.resources):
            raise TypeError("grant resources must be non-empty strings")


class Transport:
    def send(self, method, path, *, query=None, body=None, headers=None):
        """Return (status, parsed JSON or None). Raise Unavailable on transport failure."""
        raise NotImplementedError


class HttpTransport(Transport):
    """Fixed provider host. The credential is fetched at send time only.

    By default it comes from the broker's environment variable `secret_env`.
    A broker may pass `credential`, a no-argument callable that returns the
    current token, for rotating grants such as Linear's OAuth family (Lead,
    14 Dec 2026, spec/pilot-deploy.md section 3.2). The callable raises
    Unavailable when no usable token exists.
    """

    def __init__(
        self, base_url, secret_env, *, scheme="Bearer", headers=None, timeout=20, credential=None
    ):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("connector base URLs must be https")
        if credential is not None and not callable(credential):
            raise TypeError("credential must be callable")
        self.base_url = base_url.rstrip("/")
        self.secret_env = secret_env
        self.scheme = scheme
        self.headers = dict(headers or {})
        self.timeout = timeout
        self._credential = credential

    def _token(self):
        if self._credential is not None:
            return self._credential()
        return os.environ.get(self.secret_env)

    def __repr__(self):
        return f"HttpTransport({self.base_url!r}, {self.secret_env!r})"

    def send(self, method, path, *, query=None, body=None, headers=None):
        if not path.startswith("/") or "://" in path or ".." in path:
            raise Invalid()
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, method=method)
        for key, value in {**self.headers, **(headers or {})}.items():
            request.add_header(key, value)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        token = self._token()
        if not token or not isinstance(token, str):
            raise Unavailable()
        # Unredirected, and redirects are refused below, so the token can only
        # ever reach the fixed provider host (Linear review finding 1, 14 Dec 2026).
        request.add_unredirected_header("Authorization", f"{self.scheme} {token}".strip())
        del token
        try:
            with _open(request, self.timeout) as response:
                return response.status, _json(_read(response))
        except urllib.error.HTTPError as error:
            with error:
                if 300 <= error.code < 400:
                    raise Unavailable() from None
                return error.code, _json(_read(error))
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError):
            raise Unavailable() from None


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError with the 3xx code


_OPENER = urllib.request.build_opener(_RefuseRedirects)


def _open(request, timeout):
    return _OPENER.open(request, timeout=timeout)


def _read(response):
    raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise Unavailable()
    return raw


def _no_constants(_):
    raise ValueError("NaN and Infinity are not JSON")


def _json(raw):
    try:
        return json.loads(raw, parse_constant=_no_constants) if raw else None
    except (ValueError, RecursionError):
        raise Unavailable() from None


class FakeTransport(Transport):
    """Routes to an in-process fake provider and records each request. Holds no credential."""

    def __init__(self, handler):
        self.handler = handler  # handler(method, path, query, body) -> (status, json)
        self.requests = []

    def send(self, method, path, *, query=None, body=None, headers=None):
        self.requests.append((method, path, dict(query or {}), body))
        return self.handler(method, path, dict(query or {}), body)


def _same(expected, candidate):
    """Constant-time compare that never raises on hostile, non-ASCII input."""
    return hmac.compare_digest(expected.encode(), candidate.encode("utf-8", "replace"))


def verify_hmac_sha256(secret_env, body, signature, *, encoding="hex"):
    """Check a raw-body webhook signature without the secret leaving this function."""
    secret = (os.environ.get(secret_env) or "").strip()
    if not secret or not isinstance(signature, str) or not isinstance(body, bytes):
        return False
    digest = hmac.new(secret.encode(), body, hashlib.sha256).digest()
    del secret
    if encoding == "hex":
        expected = digest.hex()
    elif encoding == "base64":
        expected = base64.b64encode(digest).decode()
    else:
        raise ValueError(encoding)
    return _same(expected, signature.strip())


def verify_standard_webhook(secret_env, webhook_id, timestamp, body, signature_header):
    """Check a Standard Webhooks signature (https://www.standardwebhooks.com/).

    The secret is `whsec_<base64>`. The signed content is `{id}.{timestamp}.{body}`.
    The header holds space-separated `v1,<base64>` signatures. A missing or
    undecodable secret is a configuration fault, so it raises Unavailable
    (retryable) instead of returning False (forgery). Freshness and
    deduplication stay with the caller.
    """
    secret = (os.environ.get(secret_env) or "").strip()
    if not secret:
        raise Unavailable()
    try:
        key = base64.b64decode(secret.removeprefix("whsec_"), validate=True)
    except (binascii.Error, ValueError):
        raise Unavailable() from None
    finally:
        del secret
    if not key:
        raise Unavailable()
    if not all(isinstance(v, str) for v in (webhook_id, timestamp, signature_header)):
        return False
    if not isinstance(body, bytes):
        return False
    signed = f"{webhook_id}.{timestamp}.".encode() + body
    expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    del key
    return any(
        _same(expected, token[3:])
        for token in signature_header.split()
        if token.startswith("v1,") and len(token) > 3
    )


def check_arguments(operation, arguments):
    """A strict subset of JSON Schema: object, string, integer, boolean, enum, pattern, bounds."""
    schema = operation.input_schema
    if not isinstance(arguments, dict):
        raise Invalid()
    properties = schema.get("properties", {})
    if set(arguments) - set(properties):
        raise Invalid()
    if set(schema.get("required", ())) - set(arguments):
        raise Invalid()
    for key, value in arguments.items():
        _check_value(properties[key], value)
    return arguments


def _check_value(spec, value):
    kind = spec.get("type")
    if kind == "string":
        if not isinstance(value, str) or len(value) > spec.get("maxLength", 512):
            raise Invalid()
        if "pattern" in spec and not re.fullmatch(spec["pattern"], value):
            raise Invalid()
    elif kind == "integer":
        if type(value) is not int:
            raise Invalid()
        if not spec.get("minimum", -(2**53)) <= value <= spec.get("maximum", 2**53):
            raise Invalid()
    elif kind == "boolean":
        if type(value) is not bool:
            raise Invalid()
    else:
        raise Invalid()
    if "enum" in spec and value not in spec["enum"]:
        raise Invalid()


def clip(text):
    """Bound any text that leaves the broker."""
    if not isinstance(text, str):
        return ""
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "\n[truncated]"


class Connector:
    """Subclass per provider. Construct with a Transport; never with a credential."""

    provider = ""

    def __init__(self, transport):
        self.transport = transport

    def operations(self):
        """Return {name: Operation}. Names start with the provider, e.g. linear_issue_read."""
        raise NotImplementedError

    def call(self, grant, name, arguments):
        """Validate, check the grant, call the provider, return a small dict."""
        if grant.provider != self.provider:
            raise Denied()
        operation = self.operations().get(name)
        if operation is None:
            raise Denied()
        check_arguments(operation, arguments)
        return self.run(grant, operation, arguments)

    def run(self, grant, operation, arguments):
        raise NotImplementedError
