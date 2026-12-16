"""The exact bytes Licit signs and checks. One writer, so both ends agree.

Inferred · Licit lead (Claude Fable 5.2), 16 Dec 2026. Revised the same day
after the independent design review (`reviews/licit-design.md`, F-03, F-06,
F-12, F-13, F-14, F-15).

Two signed things:
- **A frame** from the front to an engine (broker or relay). `seal_op`,
  `seal_describe` and `seal_control` make the HTTP body; `open_body` checks it.
- **A request** from a paired device to the front. `sign_request` makes the
  headers; `verify_request` checks them.

A frame's outer JSON is flat: four short strings. Nothing nested is parsed
until the signature over the payload has been proved, and the arguments are
parsed only after their bytes match the digest inside the signed payload.

A verifier here does not remember what it has seen. The caller must claim
`ref` (frames) or `nonce` (requests) once, in its own durable store, before
acting.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from connectors.base import Grant

from .ports import MAX_FRAME_AGE_S, OP_REF_RE, AdmittedFrame, valid_person
from .signing import KEY_ID_HEX, PrivateKey, key_id, verify

FRAME_DOMAIN = b"licit-frame-v1\n"
REQUEST_DOMAIN = b"licit-device-v1\n"
FRAME_VERSION = 1
MAX_FRAME_BYTES = 512 * 1024
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_JSON_DEPTH = 32
CLOCK_SKEW_S = 5
REQUEST_WINDOW_S = 60

AUDIENCES = frozenset({"broker", "relay"})
CONTROL_ACTIONS = frozenset(
    {"begin_connect", "finish_connect", "relist", "approve_change", "disconnect", "client_metadata",
     "connect_direct", "set_allow"}
)

HEADER_DEVICE = "licit-device"
HEADER_TIMESTAMP = "licit-timestamp"
HEADER_NONCE = "licit-nonce"
HEADER_SIGNATURE = "licit-signature"

_KID_RE = re.compile(r"^[0-9a-f]{%d}$" % KEY_ID_HEX)
_NONCE_RE = re.compile(r"^[0-9a-f]{32,64}$")
_TS_RE = re.compile(r"^[1-9][0-9]{0,11}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_METHOD_RE = re.compile(r"^[A-Z]{3,7}$")
_PATH_RE = re.compile(r"^/[\x21-\x7e]{0,255}$")
_ORIGIN_RE = re.compile(r"^https?://(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|\[[0-9a-f:]{2,39}\])(?::[0-9]{1,5})?$")
_OPERATION_RE = re.compile(r"^[a-z][a-z0-9_]{0,127}$")

_COMMON_KEYS = frozenset({"v", "typ", "aud", "kid", "iat", "exp", "ref"})
_OP_KEYS = _COMMON_KEYS | {"principal", "operation", "grant", "grant_version", "args_sha256"}
_CONTROL_KEYS = _COMMON_KEYS | {"action", "person", "args_sha256"}
_DESCRIBE_KEYS = _COMMON_KEYS
_GRANT_KEYS = frozenset({"principal", "provider", "workspace", "resources"})

# Reasons a verifier may give. They go in receipts, never to the sender.
REFUSALS = frozenset(
    {
        "malformed",
        "unsigned",
        "unknown_key",
        "bad_signature",
        "wrong_audience",
        "expired",
        "args_mismatch",
        "replayed",  # set by the caller's ledger; listed here so receipts share one set
    }
)


class Refused(Exception):
    """A frame or request failed a check.

    `reason` is one of `REFUSALS`. `kid` is the sender's claimed key id, set
    only when it has the right shape, so a receipt can name it safely.
    """

    def __init__(self, reason: str, *, kid: str | None = None) -> None:
        if reason not in REFUSALS:
            raise ValueError(f"unknown refusal reason: {reason!r}")
        if kid is not None and (not isinstance(kid, str) or _KID_RE.fullmatch(kid) is None):
            kid = None
        super().__init__(reason)
        self.reason = reason
        self.kid = kid


# ------------------------------------------------------------------ helpers


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: Any, *, max_len: int = MAX_FRAME_BYTES * 2) -> bytes:
    """Strict unpadded base64url. Raises `ValueError` on anything else."""
    if not isinstance(text, str) or len(text) > max_len or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("not base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise ValueError("not base64url") from None
    if b64u(raw) != text:  # reject a second spelling of the same bytes
        raise ValueError("not canonical base64url")
    return raw


def check_json_safe(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Raise `ValueError` unless `value` survives a JSON round trip unchanged.

    Only str keys, and only str, int, bool, None, finite float, list and dict
    values, nested at most `max_depth` deep. Iterative, so deep input can't
    exhaust the stack.
    """
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("nested too deep")
        if item is None or isinstance(item, (str, bool)):
            continue
        if type(item) is int:
            continue
        if type(item) is float:
            if not math.isfinite(item):
                raise ValueError("non-finite number")
            continue
        if type(item) is dict:
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ValueError("object keys must be strings")
                stack.append((child, depth + 1))
            continue
        if type(item) is list:
            stack.extend((child, depth + 1) for child in item)
            continue
        raise ValueError("not a JSON value")


def canonical(obj: Any) -> bytes:
    """The one JSON form Licit signs: sorted keys, no spaces, ASCII, finite numbers."""
    check_json_safe(obj)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _no_constants(_: str) -> Any:
    raise ValueError("non-finite number")


def strict_json(raw: bytes) -> Any:
    """Parse JSON, refusing duplicate keys, NaN/Infinity and deep nesting. Raises `ValueError`."""
    try:
        value = json.loads(raw, object_pairs_hook=_unique, parse_constant=_no_constants)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("bad json") from exc
    check_json_safe(value)
    return value


def grant_to_wire(grant: Grant) -> dict[str, Any]:
    return {
        "principal": grant.principal,
        "provider": grant.provider,
        "workspace": grant.workspace,
        "resources": sorted(grant.resources),
    }


def _grant_from_wire(payload: Any) -> Grant:
    if not isinstance(payload, dict) or set(payload) != _GRANT_KEYS:
        raise ValueError("bad grant")
    resources = payload["resources"]
    if (
        not all(isinstance(payload[k], str) and payload[k].strip() for k in ("principal", "provider", "workspace"))
        or not isinstance(resources, list)
        or not resources
        or not all(isinstance(r, str) and r.strip() for r in resources)
    ):
        raise ValueError("bad grant")
    return Grant(
        principal=payload["principal"],
        provider=payload["provider"],
        workspace=payload["workspace"],
        resources=frozenset(resources),
    )


def _check_audience(audience: str) -> None:
    if audience not in AUDIENCES:
        raise ValueError(f"unknown audience: {audience!r}")


def _check_now(now: Any) -> int:
    if type(now) is not int or now <= 0:
        raise ValueError("now must be a positive integer of unix seconds")
    return now


# ------------------------------------------------------------------- frames


@dataclass(frozen=True)
class OpenedOp:
    frame: AdmittedFrame
    exp: int
    kid: str

    @property
    def ref(self) -> str:
        return self.frame.op_ref


@dataclass(frozen=True)
class OpenedDescribe:
    ref: str
    exp: int
    kid: str


@dataclass(frozen=True)
class OpenedControl:
    """A front's signed instruction to an engine (for example the relay's `begin_connect`).

    `person` is who the front says is asking, or None for the front itself.
    """

    ref: str
    exp: int
    kid: str
    action: str
    person: str | None
    params: dict[str, Any]


def _seal(key: PrivateKey, payload: dict[str, Any], args_bytes: bytes | None) -> bytes:
    payload_bytes = canonical(payload)
    if len(payload_bytes) > MAX_PAYLOAD_BYTES:
        raise ValueError("frame payload too large")
    body: dict[str, Any] = {
        "kid": payload["kid"],
        "payload": b64u(payload_bytes),
        "sig": b64u(key.sign(FRAME_DOMAIN + payload_bytes)),
    }
    if args_bytes is not None:
        body["args"] = b64u(args_bytes)
    out = canonical(body)
    if len(out) > MAX_FRAME_BYTES:
        raise ValueError("frame too large")
    return out


def _common(key: PrivateKey, typ: str, audience: str, now: int, ref: str) -> dict[str, Any]:
    _check_audience(audience)
    now = _check_now(now)
    if not isinstance(ref, str) or OP_REF_RE.fullmatch(ref) is None:
        raise ValueError("ref must be 32 lowercase hex characters")
    return {
        "v": FRAME_VERSION,
        "typ": typ,
        "aud": audience,
        "kid": key_id(key.public_bytes()),
        "iat": now,
        "exp": now + MAX_FRAME_AGE_S,
        "ref": ref,
    }


def seal_op(key: PrivateKey, frame: AdmittedFrame, *, audience: str, now: int) -> bytes:
    """Make the signed HTTP body for one admitted operation.

    Raises `ValueError` for arguments that are not plain JSON (non-string keys,
    NaN, nesting past `MAX_JSON_DEPTH`), so nothing is signed that `open_body`
    would refuse.
    """
    args_bytes = canonical(frame.arguments)
    payload = _common(key, "op", audience, now, frame.op_ref)
    payload.update(
        principal=frame.principal,
        operation=frame.operation,
        grant=grant_to_wire(frame.grant),
        grant_version=frame.grant_version,
        args_sha256=hashlib.sha256(args_bytes).hexdigest(),
    )
    return _seal(key, payload, args_bytes)


def seal_describe(key: PrivateKey, *, audience: str, now: int, nonce: str) -> bytes:
    """Make the signed HTTP body asking an engine to describe its connections."""
    return _seal(key, _common(key, "describe", audience, now, nonce), None)


def seal_control(
    key: PrivateKey,
    *,
    audience: str,
    now: int,
    nonce: str,
    action: str,
    person: str | None,
    params: dict[str, Any],
) -> bytes:
    """Make the signed HTTP body for one control action on an engine."""
    if action not in CONTROL_ACTIONS:
        raise ValueError(f"unknown control action: {action!r}")
    if person is not None and not valid_person(person):
        raise ValueError("bad person")
    if type(params) is not dict:
        raise ValueError("params must be a dict")
    args_bytes = canonical(params)
    payload = _common(key, "control", audience, now, nonce)
    payload.update(action=action, person=person, args_sha256=hashlib.sha256(args_bytes).hexdigest())
    return _seal(key, payload, args_bytes)


def open_body(
    body: bytes,
    *,
    trusted_keys: Mapping[str, bytes],
    audience: str,
    now: int,
) -> OpenedOp | OpenedDescribe | OpenedControl:
    """Check one signed body. Raises `Refused`; never returns a half-checked frame.

    `trusted_keys` maps key id to the 32-byte public key of a front this engine
    trusts. An empty mapping refuses everything.

    Order: size, the flat outer JSON, the key by its id, the signature, and only
    then the payload's fields, the clock, and the arguments.

    The caller must still claim `ref` once (until `exp`) before acting.
    """
    _check_audience(audience)
    now = _check_now(now)
    if not isinstance(body, (bytes, bytearray)) or not body or len(body) > MAX_FRAME_BYTES:
        raise Refused("malformed")
    try:
        outer = json.loads(bytes(body), object_pairs_hook=_unique, parse_constant=_no_constants)
    except (ValueError, UnicodeError, RecursionError):
        raise Refused("malformed") from None
    if not isinstance(outer, dict):
        raise Refused("malformed")
    kid = outer.get("kid")
    if not isinstance(kid, str) or _KID_RE.fullmatch(kid) is None:
        raise Refused("malformed")
    if outer.get("sig") in ("", None) and "payload" in outer:
        raise Refused("unsigned", kid=kid)
    if set(outer) - {"kid", "payload", "sig", "args"} or not all(isinstance(v, str) for v in outer.values()):
        raise Refused("malformed", kid=kid)
    if "payload" not in outer:
        raise Refused("malformed", kid=kid)
    try:
        payload_bytes = b64u_decode(outer["payload"], max_len=MAX_PAYLOAD_BYTES * 2)
        signature = b64u_decode(outer["sig"], max_len=128)
    except ValueError:
        raise Refused("malformed", kid=kid) from None
    if len(payload_bytes) > MAX_PAYLOAD_BYTES:
        raise Refused("malformed", kid=kid)

    public_key = trusted_keys.get(kid)
    if public_key is None or key_id(public_key) != kid:
        raise Refused("unknown_key", kid=kid)
    if not verify(public_key, FRAME_DOMAIN + payload_bytes, signature):
        raise Refused("bad_signature", kid=kid)

    # From here the payload is the front's own words.
    try:
        payload = strict_json(payload_bytes)
    except ValueError:
        raise Refused("malformed", kid=kid) from None
    if not isinstance(payload, dict):
        raise Refused("malformed", kid=kid)
    typ = payload.get("typ")
    expected = {"op": _OP_KEYS, "describe": _DESCRIBE_KEYS, "control": _CONTROL_KEYS}.get(typ)
    if expected is None or set(payload) != expected or payload["v"] != FRAME_VERSION:
        raise Refused("malformed", kid=kid)
    if payload["kid"] != kid:
        raise Refused("malformed", kid=kid)
    if payload["aud"] != audience:
        raise Refused("wrong_audience", kid=kid)
    iat, exp, ref = payload["iat"], payload["exp"], payload["ref"]
    if type(iat) is not int or type(exp) is not int:
        raise Refused("malformed", kid=kid)
    if not isinstance(ref, str) or OP_REF_RE.fullmatch(ref) is None:
        raise Refused("malformed", kid=kid)
    if not 0 < exp - iat <= MAX_FRAME_AGE_S:
        raise Refused("malformed", kid=kid)
    if iat > now + CLOCK_SKEW_S or now >= exp:
        raise Refused("expired", kid=kid)

    if typ == "describe":
        if "args" in outer:
            raise Refused("malformed", kid=kid)
        return OpenedDescribe(ref=ref, exp=exp, kid=kid)

    digest = payload["args_sha256"]
    if "args" not in outer or not isinstance(digest, str) or _SHA256_RE.fullmatch(digest) is None:
        raise Refused("malformed", kid=kid)
    try:
        args_bytes = b64u_decode(outer["args"])
    except ValueError:
        raise Refused("malformed", kid=kid) from None
    if hashlib.sha256(args_bytes).hexdigest() != digest:
        raise Refused("args_mismatch", kid=kid)
    try:
        arguments = strict_json(args_bytes)
    except ValueError:
        raise Refused("malformed", kid=kid) from None
    if type(arguments) is not dict:
        raise Refused("malformed", kid=kid)

    if typ == "control":
        action, person = payload["action"], payload["person"]
        if action not in CONTROL_ACTIONS or (person is not None and not valid_person(person)):
            raise Refused("malformed", kid=kid)
        return OpenedControl(ref=ref, exp=exp, kid=kid, action=action, person=person, params=arguments)

    try:
        frame = AdmittedFrame(
            op_ref=ref,
            principal=payload["principal"],
            operation=payload["operation"],
            arguments=arguments,
            grant=_grant_from_wire(payload["grant"]),
            grant_version=payload["grant_version"],
        )
    except (ValueError, TypeError):
        raise Refused("malformed", kid=kid) from None
    if _OPERATION_RE.fullmatch(frame.operation) is None:
        raise Refused("malformed", kid=kid)
    return OpenedOp(frame=frame, exp=exp, kid=kid)


# ----------------------------------------------------------- device requests


def normalize_origin(url: str) -> str:
    """The origin a device signs for: `scheme://host[:port]`, lower-case, no path.

    Default ports are dropped. Raises `ValueError` for anything that is not a
    plain http(s) URL, or that carries userinfo.
    """
    if not isinstance(url, str):
        raise ValueError("origin must be a string")
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ValueError("origin must be an http(s) URL without userinfo")
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        raise ValueError("bad port") from None
    default = 443 if parts.scheme == "https" else 80
    origin = f"{parts.scheme}://{host}" + (f":{port}" if port is not None and port != default else "")
    if _ORIGIN_RE.fullmatch(origin) is None:
        raise ValueError("bad origin")
    return origin


def _request_input(origin: str, method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    return REQUEST_DOMAIN + "\n".join(
        (origin, method, path, timestamp, nonce, hashlib.sha256(body).hexdigest())
    ).encode("ascii")


def sign_request(
    key: PrivateKey, *, origin: str, method: str, path: str, body: bytes, now: int, nonce: str
) -> dict[str, str]:
    """Headers a paired device adds to one request to the front at `origin`.

    `origin` must already be in `normalize_origin` form. It is signed, so a
    request made for one Licit can't be replayed to another.
    """
    now = _check_now(now)
    if not isinstance(nonce, str) or _NONCE_RE.fullmatch(nonce) is None:
        raise ValueError("nonce must be 32 to 64 lowercase hex characters")
    if not isinstance(origin, str) or normalize_origin(origin) != origin:
        raise ValueError("origin must be in normalize_origin form")
    if not isinstance(method, str) or _METHOD_RE.fullmatch(method) is None:
        raise ValueError("method must be upper-case letters")
    if not isinstance(path, str) or _PATH_RE.fullmatch(path) is None:
        raise ValueError("path must be a plain absolute path")
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body must be bytes")
    timestamp = str(now)
    signature = key.sign(_request_input(origin, method, path, timestamp, nonce, bytes(body)))
    return {
        HEADER_DEVICE: key_id(key.public_bytes()),
        HEADER_TIMESTAMP: timestamp,
        HEADER_NONCE: nonce,
        HEADER_SIGNATURE: b64u(signature),
    }


@dataclass(frozen=True)
class VerifiedRequest:
    device: str  # key id of the device key
    nonce: str
    timestamp: int
    origin: str
    hold_until: int  # keep (device, nonce) claimed until the clock is past this


def _single(headers: Mapping[str, Any], name: str) -> str | None:
    """One header value, or None when absent. A repeated header raises `Refused`."""
    value = headers.get(name)
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, Sequence) and len(value) == 1 and isinstance(value[0], str):
        return value[0]
    raise Refused("malformed")


def verify_request(
    headers: Mapping[str, str | Sequence[str]],
    *,
    method: str,
    path: str,
    body: bytes,
    public_key_for: Callable[[str], bytes | None],
    origins: Collection[str],
    now: int,
) -> VerifiedRequest:
    """Check a device-signed request. Raises `Refused`.

    `headers` has lower-case names. `public_key_for(device)` returns the
    32-byte key of an approved device, or None. `origins` are this front's own
    public origins, in `normalize_origin` form; an empty collection is an error.

    The caller must still claim `(device, nonce)` once, durably, and keep the
    claim until the clock is past `hold_until`.
    """
    now = _check_now(now)
    if isinstance(origins, str) or not origins:
        raise ValueError("origins must be a non-empty collection of origins")
    for origin in origins:
        if not isinstance(origin, str) or normalize_origin(origin) != origin:
            raise ValueError("origins must be in normalize_origin form")
    device = _single(headers, HEADER_DEVICE)
    timestamp = _single(headers, HEADER_TIMESTAMP)
    nonce = _single(headers, HEADER_NONCE)
    signature_text = _single(headers, HEADER_SIGNATURE)
    if not signature_text:
        raise Refused("unsigned")
    if (
        device is None
        or _KID_RE.fullmatch(device) is None
        or timestamp is None
        or _TS_RE.fullmatch(timestamp) is None
        or nonce is None
        or _NONCE_RE.fullmatch(nonce) is None
        or not isinstance(body, (bytes, bytearray))
        or not isinstance(method, str)
        or _METHOD_RE.fullmatch(method) is None
        or not isinstance(path, str)
        or _PATH_RE.fullmatch(path) is None
    ):
        raise Refused("malformed")
    try:
        signature = b64u_decode(signature_text, max_len=128)
    except ValueError:
        raise Refused("malformed") from None
    public_key = public_key_for(device)
    if public_key is None or key_id(public_key) != device:
        raise Refused("unknown_key")
    matched = None
    for origin in origins:
        if verify(public_key, _request_input(origin, method, path, timestamp, nonce, bytes(body)), signature):
            matched = origin
            break
    if matched is None:
        raise Refused("bad_signature")
    stamp = int(timestamp)
    if abs(now - stamp) > REQUEST_WINDOW_S:
        raise Refused("expired")
    return VerifiedRequest(
        device=device,
        nonce=nonce,
        timestamp=stamp,
        origin=matched,
        hold_until=stamp + REQUEST_WINDOW_S + 1,
    )
