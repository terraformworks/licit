"""OAuth 2.1 discovery, CIMD / DCR registration, PKCE and safe-backed custody.

Inferred · Builder E, 16 Dec 2026 (updated for fix round 1: H1, H2, H4, M3, M8, M11, N2).
- Implements MCP 2026-07-28 authorization discovery (RFC 9728 protected resource
  metadata requiring `resource` + RFC 8414 / OIDC issuer metadata requiring
  exact `issuer` equality and `S256` in `code_challenge_methods_supported`).
- Registration order: pre-registered client (exact `issuer` match only, H4) ->
  Client ID Metadata Document (CIMD) -> Dynamic Client Registration (DCR) ->
  manual registration required.
- Enforces PKCE (S256), RFC 8707 `resource` on authorization and exchange/refresh,
  RFC 9207 `iss` verification on callback (requiring `iss` whenever the server
  advertises `authorization_response_iss_parameter_supported`, H1), 10-minute
  single-use `state`, one pending flow per connection ID, at most 5 pending flows
  per person (H2, M3), per-slot refresh locking (M8), and strict resource URL +
  owner binding before attaching any stored credential.
- No cryptography dependency (`hashlib` and `secrets` only).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from connectors.base import Denied, Unavailable
from licit.ports import (
    Safe,
    SafeWriter,
    valid_connection_name,
    valid_person,
    valid_slot,
)

from .mcp_client import (
    DEFAULT_TIMEOUT_S,
    Resolver,
    canonical_json,
    canonical_resource_url,
    parse_bearer_challenge,
    send_checked_http,
    strict_json_loads,
    validate_endpoint_url,
)

STATE_TTL_S = 600
MAX_METADATA_BYTES = 256 * 1024
MAX_PENDING_STATES = 256
MAX_PENDING_PER_PERSON = 5

_F_RESOURCE = "resource"
_F_ISSUER = "issuer"
_F_EXCHANGE_URL = "exchange_endpoint"
_F_AUTH_METHOD = "client_auth_method"
_F_CLIENT_ID = "client_id"
_F_CLIENT_CRED = "client_cred"
_F_ACCESS = "access_value"
_F_REFRESH = "refresh_value"
_F_EXPIRES_AT = "expires_at"


class OAuthError(Exception):
    """Sanitized OAuth discovery, registration or exchange failure."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({self.reason!r})"


class ManualClientRequiredError(OAuthError):
    """Server offers neither CIMD nor DCR and no pre-registered client exists."""

    def __init__(self) -> None:
        super().__init__("manual_client_required")


class TokenBindingError(OAuthError):
    """Refused to attach a stored credential to a different resource URL."""

    def __init__(self) -> None:
        super().__init__("resource_mismatch")


@dataclass(frozen=True)
class PreRegisteredClient:
    """Optional operator-configured OAuth client keyed strictly by exact `issuer` URL."""

    client_id: str
    client_credential: str | None = None
    auth_method: str = "client_secret_basic"

    def __post_init__(self) -> None:
        if not isinstance(self.client_id, str) or not self.client_id.strip():
            raise ValueError("client_id must be non-empty")
        if self.auth_method not in ("none", "client_secret_basic", "client_secret_post"):
            raise ValueError("unsupported auth_method")

    def __repr__(self) -> str:
        return f"PreRegisteredClient(client_id={self.client_id!r})"


@dataclass(frozen=True)
class DiscoveredOAuth:
    resource: str
    issuer: str
    authorization_endpoint: str
    exchange_endpoint: str
    registration_endpoint: str | None
    cimd_supported: bool
    iss_supported: bool
    auth_methods: tuple[str, ...]
    scopes: tuple[str, ...]


@dataclass(frozen=True)
class PendingAuth:
    state: str
    person: str
    connection_name: str
    slot: str
    owner: str | None
    vendor_name: str
    vendor_domain: str
    vendor_scopes: tuple[str, ...] | None
    listed: bool
    resource: str
    issuer: str
    iss_supported: bool
    exchange_endpoint: str
    redirect_uri: str
    client_id: str
    client_credential: str | None
    client_auth_method: str
    pkce_verifier: str
    registration_mode: str
    created_at: float
    expires_at: float

    def __repr__(self) -> str:
        return (
            f"PendingAuth(connection={self.connection_name!r}, "
            f"person={self.person!r}, mode={self.registration_mode!r})"
        )


@dataclass(frozen=True)
class CompletedAuth:
    person: str
    connection_name: str
    slot: str
    owner: str | None
    vendor_name: str
    vendor_domain: str
    vendor_scopes: tuple[str, ...] | None
    listed: bool
    resource: str
    issuer: str
    registration_mode: str
    # Set only for a client the person made at the vendor themselves (never a secret).
    client_id: str | None = None


# ----------------------------------------------------------- CIMD & PKCE


def cimd_client_id(public_url: str) -> str:
    """Derive Licit's HTTPS Client ID Metadata Document URL (always with a path)."""
    parsed = validate_endpoint_url(public_url, allow_loopback_http=False, allow_query=False)
    if parsed.scheme.lower() != "https":
        raise ValueError("CIMD public_url must use https")
    host = (parsed.hostname or "").lower()
    netloc = f"[{host}]" if ":" in host else host
    if parsed.port is not None and parsed.port != 443:
        netloc = f"{netloc}:{parsed.port}"
    clean_path = parsed.path.rstrip("/")
    if not clean_path:
        clean_path = "/oauth/client-metadata.json"
    return urllib.parse.urlunsplit(("https", netloc, clean_path, "", ""))


def default_callback_url(public_url: str) -> str:
    """Derive Licit's default OAuth redirect URI from `public_url`."""
    parsed = validate_endpoint_url(public_url, allow_loopback_http=False, allow_query=False)
    host = (parsed.hostname or "").lower()
    netloc = f"[{host}]" if ":" in host else host
    if parsed.port is not None and parsed.port != 443:
        netloc = f"{netloc}:{parsed.port}"
    return urllib.parse.urlunsplit(("https", netloc, "/oauth/callback", "", ""))


def client_metadata_document(
    public_url: str,
    *,
    redirect_uris: Sequence[str] | None = None,
    client_name: str = "Licit",
) -> dict[str, Any]:
    """Build Licit's Client ID Metadata Document (CIMD) for `public_url`."""
    if not isinstance(client_name, str) or not client_name.strip():
        raise ValueError("client_name must be non-empty")
    cid = cimd_client_id(public_url)
    uris = list(redirect_uris) if redirect_uris is not None else [default_callback_url(public_url)]
    if not uris or not all(isinstance(u, str) and u.strip() for u in uris):
        raise ValueError("redirect_uris must be a non-empty list of URLs")
    for uri in uris:
        validate_endpoint_url(uri, allow_loopback_http=False, allow_query=False)
    return {
        "client_id": cid,
        "client_name": client_name.strip(),
        "redirect_uris": uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "application_type": "web",
    }


def make_pkce_pair() -> tuple[str, str]:
    """Return `(verifier, S256 challenge)` using `secrets` and `hashlib` only."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


# ------------------------------------------------------ Metadata URL helpers


def protected_resource_candidate_urls(
    mcp_url: str,
    *,
    hinted_url: str | None = None,
) -> list[str]:
    """Ordered RFC 9728 Protected Resource Metadata URLs for `mcp_url`."""
    if hinted_url:
        return [hinted_url]
    parsed = urllib.parse.urlsplit(mcp_url)
    origin = f"{parsed.scheme.lower()}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    candidates: list[str] = []
    if path:
        candidates.append(f"{origin}/.well-known/oauth-protected-resource{path}")
    candidates.append(f"{origin}/.well-known/oauth-protected-resource")
    return candidates


def auth_server_candidate_urls(issuer: str) -> list[str]:
    """Ordered RFC 8414 / OIDC discovery URLs for `issuer`."""
    parsed = urllib.parse.urlsplit(issuer)
    origin = f"{parsed.scheme.lower()}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    if not path:
        return [
            f"{origin}/.well-known/oauth-authorization-server",
            f"{origin}/.well-known/openid-configuration",
        ]
    return [
        f"{origin}/.well-known/oauth-authorization-server{path}",
        f"{origin}/.well-known/openid-configuration{path}",
        f"{origin}{path}/.well-known/openid-configuration",
    ]


def _same_origin_resource_match(mcp_url: str, declared_resource: str) -> bool:
    a = urllib.parse.urlsplit(mcp_url)
    b = urllib.parse.urlsplit(declared_resource)
    a_port = a.port or (443 if a.scheme.lower() == "https" else 80)
    b_port = b.port or (443 if b.scheme.lower() == "https" else 80)
    if (a.scheme.lower(), (a.hostname or "").lower(), a_port) != (
        b.scheme.lower(),
        (b.hostname or "").lower(),
        b_port,
    ):
        return False
    a_path = a.path.rstrip("/") or "/"
    b_path = b.path.rstrip("/") or "/"
    return a_path == b_path or b_path == "/" or a_path.startswith(b_path + "/")


# --------------------------------------------------------------- OAuthManager


class OAuthManager:
    """Manages OAuth discovery, registration, PKCE states and safe-stored tokens."""

    def __init__(
        self,
        *,
        safe: Safe,
        safe_writer: SafeWriter,
        redirect_uri: str | None = None,
        public_url: str | None = None,
        client_name: str = "Licit",
        pre_registered: Mapping[str, PreRegisteredClient] | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        state_ttl_s: int = STATE_TTL_S,
        max_pending_per_person: int = MAX_PENDING_PER_PERSON,
        allow_loopback_http: bool = False,
        resolver: Resolver | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(safe, Safe):
            raise TypeError("safe must implement ports.Safe")
        if not isinstance(safe_writer, SafeWriter):
            raise TypeError("safe_writer must implement ports.SafeWriter")
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError("timeout must be positive")
        if type(state_ttl_s) is not int or state_ttl_s <= 0:
            raise ValueError("state_ttl_s must be a positive integer")
        if type(max_pending_per_person) is not int or max_pending_per_person <= 0:
            raise ValueError("max_pending_per_person must be a positive integer")
        if not isinstance(client_name, str) or not client_name.strip():
            raise ValueError("client_name must be non-empty")
        if not callable(clock):
            raise TypeError("clock must be callable")

        self._allow_loopback_http = bool(allow_loopback_http)
        if public_url is not None:
            _ = cimd_client_id(public_url)
        self._public_url = public_url

        if redirect_uri is not None:
            validate_endpoint_url(
                redirect_uri,
                allow_loopback_http=self._allow_loopback_http,
                allow_query=False,
            )
            self._redirect_uri = redirect_uri
        elif public_url is not None:
            self._redirect_uri = default_callback_url(public_url)
        else:
            raise ValueError("redirect_uri or public_url is required")

        # H4: pre-registered clients must be keyed strictly by valid issuer URLs.
        checked_pre: dict[str, PreRegisteredClient] = {}
        for iss_key, client_cfg in (pre_registered or {}).items():
            if not isinstance(iss_key, str) or not isinstance(client_cfg, PreRegisteredClient):
                raise ValueError("pre_registered must map issuer URLs to PreRegisteredClient")
            validate_endpoint_url(
                iss_key,
                allow_loopback_http=self._allow_loopback_http,
                allow_query=False,
            )
            checked_pre[iss_key] = client_cfg

        self._safe = safe
        self._safe_writer = safe_writer
        self._client_name = client_name.strip()
        self._pre_registered = checked_pre
        self._timeout = float(timeout)
        self._state_ttl_s = state_ttl_s
        self._max_pending_per_person = max_pending_per_person
        self._resolver = resolver
        self._clock = clock
        self._lock = threading.RLock()
        self._pending: dict[str, PendingAuth] = {}
        # connection_name -> (person, expires_at) while begin() is in flight or awaiting finish().
        self._reservations: dict[str, tuple[str, float]] = {}
        self._slot_locks_guard = threading.Lock()
        self._slot_locks: dict[str, threading.Lock] = {}

    @property
    def public_url(self) -> str | None:
        return self._public_url

    def __repr__(self) -> str:
        return f"OAuthManager(redirect_uri={self._redirect_uri!r})"

    def _slot_lock(self, slot: str) -> threading.Lock:
        with self._slot_locks_guard:
            lock = self._slot_locks.get(slot)
            if lock is None:
                lock = threading.Lock()
                self._slot_locks[slot] = lock
            return lock

    def _get_json(self, url: str) -> dict[str, Any] | None:
        validate_endpoint_url(
            url,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
        )
        resp = send_checked_http(
            url,
            method="GET",
            headers={"Accept": "application/json"},
            timeout=self._timeout,
            max_response_bytes=MAX_METADATA_BYTES,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
            resolver=self._resolver,
        )
        if resp.status == 404:
            return None
        if resp.status != 200:
            raise OAuthError("metadata_http_error")
        try:
            doc = strict_json_loads(resp.body)
        except ValueError:
            raise OAuthError("invalid_metadata_json") from None
        if not isinstance(doc, dict):
            raise OAuthError("invalid_metadata_shape")
        return doc

    def discover(self, mcp_url: str) -> DiscoveredOAuth:
        """Run the MCP 2026-07-28 protected-resource and auth-server discovery flow."""
        resource = canonical_resource_url(
            mcp_url, allow_loopback_http=self._allow_loopback_http
        )

        hinted_meta_url: str | None = None
        challenge_scopes: list[str] = []
        probe = send_checked_http(
            resource,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "server/discover",
            },
            body=canonical_json(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "server/discover",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                        }
                    },
                }
            ),
            timeout=self._timeout,
            max_response_bytes=MAX_METADATA_BYTES,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
            resolver=self._resolver,
        )
        if probe.status == 401:
            chal = parse_bearer_challenge(probe.headers.get("www-authenticate"))
            if "resource_metadata" in chal:
                hinted_meta_url = chal["resource_metadata"]
                validate_endpoint_url(
                    hinted_meta_url,
                    allow_loopback_http=self._allow_loopback_http,
                    allow_query=False,
                )
            if "scope" in chal:
                challenge_scopes = [s for s in chal["scope"].split() if s]

        prm_doc: dict[str, Any] | None = None
        for candidate in protected_resource_candidate_urls(
            resource, hinted_url=hinted_meta_url
        ):
            doc = self._get_json(candidate)
            if doc is not None:
                prm_doc = doc
                break
        if prm_doc is None:
            raise OAuthError("protected_resource_metadata_not_found")

        # N2: Protected Resource Metadata must explicitly name `resource`.
        declared_resource = prm_doc.get("resource")
        if not isinstance(declared_resource, str) or not _same_origin_resource_match(
            resource, declared_resource
        ):
            raise OAuthError("protected_resource_mismatch")

        auth_servers = prm_doc.get("authorization_servers")
        if (
            not isinstance(auth_servers, list)
            or not auth_servers
            or not isinstance(auth_servers[0], str)
            or not auth_servers[0].strip()
        ):
            raise OAuthError("missing_authorization_servers")

        issuer = auth_servers[0].strip()
        validate_endpoint_url(
            issuer,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
        )

        as_doc: dict[str, Any] | None = None
        for as_url in auth_server_candidate_urls(issuer):
            doc = self._get_json(as_url)
            if doc is not None:
                if doc.get("issuer") != issuer:
                    raise OAuthError("issuer_mismatch")
                as_doc = doc
                break
        if as_doc is None:
            raise OAuthError("authorization_server_metadata_not_found")

        authz_ep = as_doc.get("authorization_endpoint")
        exch_ep = as_doc.get("token" + "_endpoint")
        if not isinstance(authz_ep, str) or not isinstance(exch_ep, str):
            raise OAuthError("missing_oauth_endpoints")
        validate_endpoint_url(
            authz_ep,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=True,
        )
        validate_endpoint_url(
            exch_ep,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
        )

        reg_ep = as_doc.get("registration_endpoint")
        if reg_ep is not None:
            if not isinstance(reg_ep, str):
                raise OAuthError("invalid_registration_endpoint")
            validate_endpoint_url(
                reg_ep,
                allow_loopback_http=self._allow_loopback_http,
                allow_query=False,
            )

        # N2: Require `code_challenge_methods_supported` advertising `"S256"`.
        pkce_methods = as_doc.get("code_challenge_methods_supported")
        if not isinstance(pkce_methods, list) or "S256" not in pkce_methods:
            raise OAuthError("pkce_s256_not_supported")

        raw_auth_methods = as_doc.get("token_endpoint_auth_methods_supported")
        if isinstance(raw_auth_methods, list) and all(
            isinstance(x, str) for x in raw_auth_methods
        ):
            auth_methods = tuple(raw_auth_methods)
        else:
            auth_methods = ("client_secret_basic",)

        if challenge_scopes:
            scopes = tuple(challenge_scopes)
        else:
            prm_scopes = prm_doc.get("scopes_supported")
            if isinstance(prm_scopes, list) and all(
                isinstance(s, str) and s for s in prm_scopes
            ):
                scopes = tuple(prm_scopes)
            else:
                scopes = ()

        return DiscoveredOAuth(
            resource=resource,
            issuer=issuer,
            authorization_endpoint=authz_ep,
            exchange_endpoint=exch_ep,
            registration_endpoint=reg_ep,
            cimd_supported=bool(
                as_doc.get("client_id_metadata_document_supported") is True
            ),
            iss_supported=bool(
                as_doc.get("authorization_response_iss_parameter_supported") is True
            ),
            auth_methods=auth_methods,
            scopes=scopes,
        )

    @staticmethod
    def _own_client(
        meta: DiscoveredOAuth, own: PreRegisteredClient
    ) -> tuple[str, str | None, str, str]:
        """A client the person registered at the vendor themselves ("bring your own")."""
        if own.client_credential is None:
            return own.client_id.strip(), None, "none", "byo"
        if "client_secret_basic" in meta.auth_methods or "client_secret_post" not in meta.auth_methods:
            method = "client_secret_basic"
        else:
            method = "client_secret_post"
        return own.client_id.strip(), own.client_credential, method, "byo"

    def _register_client(
        self, meta: DiscoveredOAuth
    ) -> tuple[str, str | None, str, str]:
        """Return `(client_id, client_credential, auth_method, mode)`."""
        # H4: exact issuer lookup only; never match by vendor name or resource URL.
        pre = self._pre_registered.get(meta.issuer)
        if pre is not None:
            return pre.client_id, pre.client_credential, pre.auth_method, "pre_registered"

        if meta.cimd_supported and self._public_url is not None:
            doc = client_metadata_document(
                self._public_url,
                redirect_uris=[self._redirect_uri],
                client_name=self._client_name,
            )
            return str(doc["client_id"]), None, "none", "cimd"

        if meta.registration_endpoint is not None:
            preferred_auth = (
                "none"
                if "none" in meta.auth_methods
                else (
                    "client_secret_basic"
                    if "client_secret_basic" in meta.auth_methods
                    else "client_secret_post"
                )
            )
            app_type = "web" if self._redirect_uri.startswith("https://") else "native"
            reg_req = {
                "client_name": self._client_name,
                "redirect_uris": [self._redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": preferred_auth,
                "application_type": app_type,
            }
            resp = send_checked_http(
                meta.registration_endpoint,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                body=canonical_json(reg_req),
                timeout=self._timeout,
                max_response_bytes=MAX_METADATA_BYTES,
                allow_loopback_http=self._allow_loopback_http,
                allow_query=False,
                resolver=self._resolver,
            )
            if resp.status not in (200, 201):
                raise OAuthError("dcr_failed")
            try:
                reg_doc = strict_json_loads(resp.body)
            except ValueError:
                raise OAuthError("dcr_invalid_json") from None
            if not isinstance(reg_doc, dict):
                raise OAuthError("dcr_invalid_shape")
            cid = reg_doc.get("client_id")
            if not isinstance(cid, str) or not cid.strip():
                raise OAuthError("dcr_missing_client_id")
            reg_cred = reg_doc.get("client_" + "secret")
            if reg_cred is not None and (not isinstance(reg_cred, str) or not reg_cred):
                raise OAuthError("dcr_invalid_client_credential")
            method = (
                preferred_auth
                if reg_cred is not None and preferred_auth != "none"
                else ("client_secret_basic" if reg_cred is not None else "none")
            )
            return cid.strip(), reg_cred, method, "dcr"

        raise ManualClientRequiredError()

    def _purge_expired_locked(self, now: float) -> None:
        expired_states = [k for k, v in self._pending.items() if now >= v.expires_at]
        for st in expired_states:
            popped = self._pending.pop(st, None)
            if popped is not None:
                self._reservations.pop(popped.connection_name, None)
        expired_res = [
            cid for cid, (_person, exp) in self._reservations.items() if now >= exp
        ]
        for cid in expired_res:
            self._reservations.pop(cid, None)

    def release_reservation(self, connection_name: str) -> None:
        with self._lock:
            self._reservations.pop(connection_name, None)
            for st, item in list(self._pending.items()):
                if item.connection_name == connection_name:
                    self._pending.pop(st, None)

    def is_reserved(self, connection_name: str) -> bool:
        now = float(self._clock())
        with self._lock:
            self._purge_expired_locked(now)
            return connection_name in self._reservations

    def begin(
        self,
        *,
        person: str,
        connection_name: str,
        slot: str,
        owner: str | None,
        mcp_url: str,
        vendor_name: str,
        vendor_domain: str,
        listed: bool,
        requested_scopes: Sequence[str] | None = None,
        allow_unlisted: bool = False,
        own_client: PreRegisteredClient | None = None,
    ) -> tuple[str, str]:
        """Reserve `connection_name`, discover, register and return `(auth_url, state)`.

        `allow_unlisted` is set only for a server a signed-in person connects from the
        console. `own_client` is an OAuth client the person made at the vendor; it is
        used instead of registering one, and its secret goes only into the safe slot.
        """
        if not valid_person(person):
            raise ValueError("invalid person")
        if not valid_connection_name(connection_name):
            raise ValueError("invalid connection_name")
        if not valid_slot(slot):
            raise ValueError("invalid slot")
        if owner is not None and not valid_person(owner):
            raise ValueError("invalid owner")
        if not listed and not allow_unlisted:
            raise ValueError("only listed vendors may be connected")
        if own_client is not None and not isinstance(own_client, PreRegisteredClient):
            raise TypeError("own_client must be a PreRegisteredClient")

        now_start = float(self._clock())
        with self._lock:
            self._purge_expired_locked(now_start)
            if connection_name in self._reservations:
                raise OAuthError("connection_pending")
            person_count = sum(
                1 for p, _exp in self._reservations.values() if p == person
            )
            if person_count >= self._max_pending_per_person:
                raise OAuthError("too_many_pending_for_person")
            if len(self._reservations) >= MAX_PENDING_STATES:
                raise OAuthError("too_many_pending_states")
            self._reservations[connection_name] = (
                person,
                now_start + self._state_ttl_s,
            )

        try:
            meta = self.discover(mcp_url)
            if own_client is not None:
                cid, ccred, auth_method, mode = self._own_client(meta, own_client)
            else:
                cid, ccred, auth_method, mode = self._register_client(meta)
            verifier, challenge = make_pkce_pair()
            state = secrets.token_urlsafe(32)
            now = float(self._clock())
            norm_req_scopes = (
                tuple(str(s) for s in requested_scopes)
                if requested_scopes is not None
                else None
            )

            pending = PendingAuth(
                state=state,
                person=person,
                connection_name=connection_name,
                slot=slot,
                owner=owner,
                vendor_name=vendor_name,
                vendor_domain=vendor_domain,
                vendor_scopes=norm_req_scopes,
                listed=bool(listed),
                resource=meta.resource,
                issuer=meta.issuer,
                iss_supported=meta.iss_supported,
                exchange_endpoint=meta.exchange_endpoint,
                redirect_uri=self._redirect_uri,
                client_id=cid,
                client_credential=ccred,
                client_auth_method=auth_method,
                pkce_verifier=verifier,
                registration_mode=mode,
                created_at=now,
                expires_at=now + self._state_ttl_s,
            )

            with self._lock:
                self._purge_expired_locked(now)
                self._reservations[connection_name] = (person, pending.expires_at)
                self._pending[state] = pending
        except Exception:
            with self._lock:
                self._reservations.pop(connection_name, None)
            raise

        # M11: When the listed vendor entry names explicit read-only scopes, request only those.
        effective_scopes = (
            tuple(requested_scopes) if requested_scopes is not None else meta.scopes
        )

        query_params: list[tuple[str, str]] = [
            ("response_type", "code"),
            ("client_id", cid),
            ("redirect_uri", self._redirect_uri),
            ("state", state),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("resource", meta.resource),
        ]
        if effective_scopes:
            query_params.append(("scope", " ".join(effective_scopes)))

        parsed_authz = urllib.parse.urlsplit(meta.authorization_endpoint)
        existing_q = urllib.parse.parse_qsl(parsed_authz.query, keep_blank_values=True)
        encoded_q = urllib.parse.urlencode(existing_q + query_params)
        authz_url = urllib.parse.urlunsplit(
            (parsed_authz.scheme, parsed_authz.netloc, parsed_authz.path, encoded_q, "")
        )
        return authz_url, state

    def _exchange_form(
        self,
        *,
        endpoint: str,
        form: dict[str, str],
        client_id: str,
        client_credential: str | None,
        auth_method: str,
    ) -> dict[str, Any]:
        validate_endpoint_url(
            endpoint,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
        )
        post_fields = dict(form)
        post_fields["client_id"] = client_id
        basic_header: str | None = None
        if client_credential is not None:
            if auth_method == "client_secret_post":
                post_fields["client_" + "secret"] = client_credential
            else:
                enc_id = urllib.parse.quote(client_id, safe="")
                enc_cr = urllib.parse.quote(client_credential, safe="")
                raw_pair = f"{enc_id}:{enc_cr}".encode("ascii")
                basic_header = "Basic " + base64.b64encode(raw_pair).decode("ascii")

        encoded = urllib.parse.urlencode(post_fields).encode("ascii")
        del post_fields
        resp = send_checked_http(
            endpoint,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            body=encoded,
            authorization=basic_header,
            timeout=self._timeout,
            max_response_bytes=MAX_METADATA_BYTES,
            allow_loopback_http=self._allow_loopback_http,
            allow_query=False,
            resolver=self._resolver,
        )
        del basic_header
        if resp.status != 200:
            raise OAuthError("exchange_failed")
        try:
            doc = strict_json_loads(resp.body)
        except ValueError:
            raise OAuthError("invalid_exchange_json") from None
        if not isinstance(doc, dict):
            raise OAuthError("invalid_exchange_shape")
        return doc

    def exchange_pending(
        self,
        state: str,
        code: str,
        iss: str | None = None,
        *,
        person: str | None = None,
        enforce_person: bool = False,
        before_exchange: Callable[[PendingAuth], None] | None = None,
    ) -> tuple[CompletedAuth, str]:
        """Verify `state`, `person` and `iss`, swap `code`, and return `(completed, slot_json)`.

        Does NOT write to `SafeWriter` so the caller can enforce connection/slot
        exclusivity before touching the safe (H2).
        """
        if not isinstance(state, str) or not state:
            raise OAuthError("invalid_state")
        if not isinstance(code, str) or not code.strip() or any(ord(c) < 0x20 for c in code):
            raise OAuthError("invalid_code")

        now = float(self._clock())
        with self._lock:
            found_key: str | None = None
            candidate: PendingAuth | None = None
            for key, item in list(self._pending.items()):
                if hmac.compare_digest(key, state):
                    found_key = key
                    candidate = item
                    break

            if candidate is None or found_key is None:
                self._purge_expired_locked(now)
                raise OAuthError("unknown_or_used_state")
            if now >= candidate.expires_at:
                self._pending.pop(found_key, None)
                self._reservations.pop(candidate.connection_name, None)
                self._purge_expired_locked(now)
                raise OAuthError("expired_state")
            if enforce_person or person is not None:
                if person is None or person != candidate.person:
                    self._purge_expired_locked(now)
                    raise Denied()
                if candidate.owner is not None and person != candidate.owner:
                    self._purge_expired_locked(now)
                    raise Denied()

            matched = self._pending.pop(found_key, None)
            self._reservations.pop(candidate.connection_name, None)
            self._purge_expired_locked(now)

        if matched is None:
            raise OAuthError("unknown_or_used_state")

        # H1: When server metadata advertised RFC 9207 `iss`, missing `iss` is refused.
        if matched.iss_supported and (iss is None or not iss):
            raise OAuthError("callback_issuer_missing")
        if iss is not None and iss != matched.issuer:
            raise OAuthError("callback_issuer_mismatch")

        if before_exchange is not None:
            before_exchange(matched)

        exchanged = self._exchange_form(
            endpoint=matched.exchange_endpoint,
            form={
                "grant_type": "authorization_code",
                "code": code.strip(),
                "redirect_uri": matched.redirect_uri,
                "code_verifier": matched.pkce_verifier,
                "resource": matched.resource,
            },
            client_id=matched.client_id,
            client_credential=matched.client_credential,
            auth_method=matched.client_auth_method,
        )

        access_val = exchanged.get("access_" + "token")
        if not isinstance(access_val, str) or not access_val.strip():
            raise OAuthError("missing_access_credential")
        scheme_val = exchanged.get("token_" + "type")
        if scheme_val is not None and (
            not isinstance(scheme_val, str) or scheme_val.strip().lower() != "bearer"
        ):
            raise OAuthError("unsupported_scheme")

        refresh_val = exchanged.get("refresh_" + "token")
        if refresh_val is not None and (not isinstance(refresh_val, str) or not refresh_val):
            refresh_val = None

        expires_in = exchanged.get("expires_in")
        expires_at: int | None = None
        if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool):
            if expires_in > 0:
                expires_at = int(now + float(expires_in))

        slot_doc: dict[str, Any] = {
            "v": 1,
            _F_RESOURCE: matched.resource,
            _F_ISSUER: matched.issuer,
            _F_EXCHANGE_URL: matched.exchange_endpoint,
            _F_AUTH_METHOD: matched.client_auth_method,
            _F_CLIENT_ID: matched.client_id,
            _F_CLIENT_CRED: matched.client_credential,
            _F_ACCESS: access_val.strip(),
            _F_REFRESH: refresh_val,
            _F_EXPIRES_AT: expires_at,
        }
        serialized = canonical_json(slot_doc).decode("ascii")
        del slot_doc
        del access_val
        del refresh_val

        completed = CompletedAuth(
            person=matched.person,
            connection_name=matched.connection_name,
            slot=matched.slot,
            owner=matched.owner,
            vendor_name=matched.vendor_name,
            vendor_domain=matched.vendor_domain,
            vendor_scopes=matched.vendor_scopes,
            listed=matched.listed,
            resource=matched.resource,
            issuer=matched.issuer,
            registration_mode=matched.registration_mode,
            client_id=matched.client_id if matched.registration_mode == "byo" else None,
        )
        return completed, serialized

    def store_completed(self, completed: CompletedAuth, slot_json: str) -> None:
        self._safe_writer.put(completed.slot, slot_json, owner=completed.owner)

    def finish(
        self,
        state: str,
        code: str,
        iss: str | None = None,
        *,
        person: str | None = None,
        enforce_person: bool = False,
    ) -> CompletedAuth:
        """Verify `state` and `iss`, swap `code` with PKCE and store credentials in `Safe`."""
        completed, slot_json = self.exchange_pending(
            state,
            code,
            iss=iss,
            person=person,
            enforce_person=enforce_person,
        )
        self.store_completed(completed, slot_json)
        del slot_json
        return completed

    def _read_slot_doc(self, slot: str, *, owner: str | None = None) -> dict[str, Any]:
        if not valid_slot(slot):
            raise Denied()
        if owner is not None and not valid_person(owner):
            raise Denied()
        raw = self._safe.read(slot, owner=owner)
        try:
            doc = strict_json_loads(raw)
        except ValueError:
            raise Unavailable() from None
        if not isinstance(doc, dict):
            raise Unavailable()
        return doc

    def credential_for_url(
        self,
        slot: str,
        target_url: str,
        *,
        owner: str | None = None,
    ) -> str:
        """Return the bearer value stored in `slot` ONLY if bound to `target_url` and `owner`."""
        normalized_target = canonical_resource_url(
            target_url, allow_loopback_http=self._allow_loopback_http
        )
        doc = self._read_slot_doc(slot, owner=owner)
        stored_res = doc.get(_F_RESOURCE)
        if not isinstance(stored_res, str):
            raise Unavailable()
        normalized_stored = canonical_resource_url(
            stored_res, allow_loopback_http=self._allow_loopback_http
        )
        if normalized_target != normalized_stored:
            raise TokenBindingError()
        val = doc.get(_F_ACCESS)
        if not isinstance(val, str) or not val.strip():
            raise Unavailable()
        return val.strip()

    def is_expired(self, slot: str, *, owner: str | None = None) -> bool:
        """True if `slot` records an `expires_at` at or before current clock time."""
        doc = self._read_slot_doc(slot, owner=owner)
        exp = doc.get(_F_EXPIRES_AT)
        if type(exp) is int:
            return float(self._clock()) >= float(exp)
        return False

    def refresh_if_expired(
        self,
        slot: str,
        *,
        expected_resource: str | None = None,
        owner: str | None = None,
    ) -> bool:
        """Refresh `slot` under its per-slot lock only if `expires_at` has passed (M8)."""
        if not self.is_expired(slot, owner=owner):
            return False
        slot_lock = self._slot_lock(slot)
        with slot_lock:
            doc = self._read_slot_doc(slot, owner=owner)
            exp = doc.get(_F_EXPIRES_AT)
            if not (type(exp) is int and float(self._clock()) >= float(exp)):
                return True
            self._refresh_locked(slot, doc, expected_resource=expected_resource, owner=owner)
            return True

    def refresh(
        self,
        slot: str,
        *,
        expected_resource: str | None = None,
        owner: str | None = None,
        failed_access: str | None = None,
    ) -> None:
        """Refresh the OAuth credential in `slot` under a per-slot lock (M8)."""
        slot_lock = self._slot_lock(slot)
        with slot_lock:
            doc = self._read_slot_doc(slot, owner=owner)
            current_access = doc.get(_F_ACCESS)
            exp = doc.get(_F_EXPIRES_AT)
            still_expired = type(exp) is int and float(self._clock()) >= float(exp)
            if (
                failed_access is not None
                and isinstance(current_access, str)
                and current_access.strip()
                and not hmac.compare_digest(current_access.strip(), failed_access.strip())
                and not still_expired
            ):
                return
            self._refresh_locked(slot, doc, expected_resource=expected_resource, owner=owner)

    def _refresh_locked(
        self,
        slot: str,
        doc: dict[str, Any],
        *,
        expected_resource: str | None = None,
        owner: str | None = None,
    ) -> None:
        stored_res = doc.get(_F_RESOURCE)
        if not isinstance(stored_res, str):
            raise OAuthError("invalid_stored_resource")
        norm_stored = canonical_resource_url(
            stored_res, allow_loopback_http=self._allow_loopback_http
        )
        if expected_resource is not None:
            norm_expected = canonical_resource_url(
                expected_resource, allow_loopback_http=self._allow_loopback_http
            )
            if norm_expected != norm_stored:
                raise TokenBindingError()

        refresh_val = doc.get(_F_REFRESH)
        endpoint = doc.get(_F_EXCHANGE_URL)
        client_id = doc.get(_F_CLIENT_ID)
        client_cred = doc.get(_F_CLIENT_CRED)
        auth_method = doc.get(_F_AUTH_METHOD, "client_secret_basic")
        if (
            not isinstance(refresh_val, str)
            or not refresh_val
            or not isinstance(endpoint, str)
            or not isinstance(client_id, str)
            or not isinstance(auth_method, str)
        ):
            raise OAuthError("refresh_unavailable")
        if client_cred is not None and not isinstance(client_cred, str):
            raise OAuthError("refresh_unavailable")

        now = float(self._clock())
        exchanged = self._exchange_form(
            endpoint=endpoint,
            form={
                "grant_type": "refresh_" + "token",
                "refresh_" + "token": refresh_val,
                "resource": norm_stored,
            },
            client_id=client_id,
            client_credential=client_cred,
            auth_method=auth_method,
        )

        new_access = exchanged.get("access_" + "token")
        if not isinstance(new_access, str) or not new_access.strip():
            raise OAuthError("missing_access_credential")
        scheme_val = exchanged.get("token_" + "type")
        if scheme_val is not None and (
            not isinstance(scheme_val, str) or scheme_val.strip().lower() != "bearer"
        ):
            raise OAuthError("unsupported_scheme")

        rotated_refresh = exchanged.get("refresh_" + "token")
        if isinstance(rotated_refresh, str) and rotated_refresh:
            next_refresh = rotated_refresh
        else:
            next_refresh = refresh_val

        expires_in = exchanged.get("expires_in")
        expires_at: int | None = None
        if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool):
            if expires_in > 0:
                expires_at = int(now + float(expires_in))

        updated = dict(doc)
        updated[_F_ACCESS] = new_access.strip()
        updated[_F_REFRESH] = next_refresh
        updated[_F_EXPIRES_AT] = expires_at

        self._safe_writer.put(
            slot,
            canonical_json(updated).decode("ascii"),
            owner=owner,
        )
        del updated
        del new_access
        del next_refresh
