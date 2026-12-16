"""Broker engine for Licit: runs reviewed connectors with keys from a `Safe`.

Handles admitted frames from the front, re-checks private connection ownership,
aliases connection names onto underlying connectors, blocks effect operations,
and maps every result or error to a `BrokerReply` without leaking exceptions
or keys.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from connectors.base import Connector, Denied, Grant, Invalid, Operation, Unavailable
from connectors.github import GitHubConnector
from connectors.linear import LinearConnector

from .connections import ConnectionRegistry
from .ports import AdmittedFrame, BrokerReply, Connection, Safe, valid_connection_name

CredentialFn = Callable[[], str]
ConnectorFactory = Callable[[CredentialFn], Connector]


def _default_github(credential: CredentialFn) -> Connector:
    return GitHubConnector.live(credential=credential)


def _default_linear(credential: CredentialFn) -> Connector:
    # Personal API keys on Linear use no Bearer prefix (`aws/broker_handler.py`).
    return LinearConnector.live(credential=credential, scheme="")


DEFAULT_FACTORIES: dict[str, ConnectorFactory] = {
    "github": _default_github,
    "linear": _default_linear,
}


def _unavailable_from(exc: Unavailable) -> BrokerReply:
    text = str(exc).strip()
    try:
        return BrokerReply.unavailable(text)
    except ValueError:
        return BrokerReply.unavailable("Unavailable")


def _no_credential() -> str:
    raise Unavailable("Unavailable")


class AliasedConnector(Connector):
    """Wrap a connector under a different connection name (for example `linearb` -> `linear`)."""

    def __init__(self, name: str, inner: Connector) -> None:
        if not valid_connection_name(name):
            raise ValueError("bad connection name")
        if not isinstance(inner, Connector):
            raise TypeError("inner must be a Connector")
        if not isinstance(inner.provider, str) or not inner.provider:
            raise ValueError("inner connector must define a non-empty provider")
        super().__init__(inner.transport)
        self.provider = name
        self._inner = inner
        self._alias_prefix = f"{name}_"
        self._inner_prefix = f"{inner.provider}_"

    def operations(self) -> dict[str, Operation]:
        aliased: dict[str, Operation] = {}
        for op_name, op in self._inner.operations().items():
            if not isinstance(op_name, str) or not op_name.startswith(self._inner_prefix):
                continue
            new_name = self._alias_prefix + op_name[len(self._inner_prefix) :]
            aliased[new_name] = Operation(
                name=new_name,
                description=op.description,
                input_schema=op.input_schema,
                effect=op.effect,
                requires_any=op.requires_any,
            )
        return aliased

    def call(self, grant: Grant, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(grant, Grant) or grant.provider != self.provider:
            raise Denied()
        if not isinstance(name, str) or not name.startswith(self._alias_prefix):
            raise Denied()
        inner_op_name = self._inner_prefix + name[len(self._alias_prefix) :]
        inner_op = self._inner.operations().get(inner_op_name)
        if inner_op is None or inner_op.effect:
            raise Denied()
        inner_grant = Grant(
            principal=grant.principal,
            provider=self._inner.provider,
            workspace=grant.workspace,
            resources=grant.resources,
        )
        return self._inner.call(inner_grant, inner_op_name, arguments)

    def run(self, grant: Grant, operation: Operation, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.call(grant, operation.name, arguments)


class ConnectorEngine:
    """Broker-side `ports.Engine` backed by a `ConnectionRegistry` and a `Safe`."""

    def __init__(
        self,
        registry: ConnectionRegistry,
        safe: Safe,
        *,
        factories: Mapping[str, ConnectorFactory] | None = None,
    ) -> None:
        if not isinstance(registry, ConnectionRegistry):
            raise TypeError("registry must be a ConnectionRegistry")
        if not isinstance(safe, Safe):
            raise TypeError("safe must implement Safe")
        if factories is None:
            resolved_factories = dict(DEFAULT_FACTORIES)
        else:
            if not isinstance(factories, Mapping) or not factories:
                raise ValueError("factories must be a non-empty mapping")
            resolved_factories = {}
            for key, fn in factories.items():
                if not isinstance(key, str) or not key or not callable(fn):
                    raise ValueError("each factory entry must map a non-empty name to a callable")
                resolved_factories[key] = fn
        self._registry = registry
        self._safe = safe
        self._factories = resolved_factories

    def __repr__(self) -> str:
        return "ConnectorEngine()"

    def _build_connector(self, conn: Connection, credential: CredentialFn) -> Connector | None:
        factory = self._factories.get(conn.connector)
        if factory is None:
            return None
        inner = factory(credential)
        if not isinstance(inner, Connector):
            raise TypeError("factory did not return a Connector")
        if conn.name != inner.provider:
            return AliasedConnector(conn.name, inner)
        return inner

    def handle(self, frame: AdmittedFrame) -> BrokerReply:
        """Run one admitted frame and return a `BrokerReply`. Never raises."""
        if not isinstance(frame, AdmittedFrame):
            return BrokerReply.invalid()
        if frame.grant.principal != frame.principal:
            return BrokerReply.denied()

        try:
            conn = self._registry.get(frame.grant.provider)
        except Exception:  # noqa: BLE001 - fail closed without leaking details
            return BrokerReply.unavailable("Unavailable", reason="broker_fault")
        if conn is None:
            return BrokerReply.denied()
        if not conn.usable_by(frame.principal):
            return BrokerReply.denied()
        if not conn.within_ceiling(frame.grant):
            return BrokerReply.denied()

        def _credential(slot: str = conn.slot, owner: str | None = conn.owner) -> str:
            return self._safe.read(slot, owner=owner)

        try:
            connector = self._build_connector(conn, _credential)
        except Denied:
            return BrokerReply.denied()
        except Invalid:
            return BrokerReply.invalid()
        except Unavailable as exc:
            return _unavailable_from(exc)
        except Exception:  # noqa: BLE001 - never leak raw exceptions
            return BrokerReply.unavailable("Unavailable", reason="broker_fault")

        if connector is None:
            return BrokerReply.denied()

        try:
            op_spec = connector.operations().get(frame.operation)
        except Exception:  # noqa: BLE001
            return BrokerReply.unavailable("Unavailable", reason="broker_fault")
        if op_spec is None or op_spec.effect:
            return BrokerReply.denied()

        try:
            slot_state = self._safe.describe(conn.slot)
        except Unavailable as exc:
            return _unavailable_from(exc)
        except Exception:  # noqa: BLE001 - fail closed without leaking details
            return BrokerReply.unavailable("Unavailable", reason="broker_fault")
        if slot_state.is_set and slot_state.owner != conn.owner:
            return BrokerReply.denied()

        try:
            projection = connector.call(frame.grant, frame.operation, frame.arguments)
        except Denied:
            return BrokerReply.denied()
        except Invalid:
            return BrokerReply.invalid()
        except Unavailable as exc:
            return _unavailable_from(exc)
        except Exception:  # noqa: BLE001 - never leak raw exception text across broker boundary
            return BrokerReply.unavailable("Unavailable", reason="broker_fault")

        if not isinstance(projection, dict):
            return BrokerReply.unavailable("Unavailable", reason="broker_fault")
        return BrokerReply(ok=True, result=projection)

    def describe(self) -> dict[str, Any]:
        """Describe all registered connections and read-only operations. Never reads keys."""
        described: list[dict[str, Any]] = []
        for conn in self._registry.all():
            try:
                slot_set = bool(self._safe.describe(conn.slot).is_set)
            except Unavailable:
                slot_set = False

            ops_list: list[dict[str, Any]] = []
            try:
                connector = self._build_connector(conn, _no_credential)
            except Exception:  # noqa: BLE001
                connector = None
            if connector is not None:
                for op_name, op in sorted(connector.operations().items()):
                    if op.effect:
                        continue
                    ops_list.append(
                        {
                            "name": op.name,
                            "description": op.description,
                            "input_schema": op.input_schema,
                            "requires_any": (
                                None if op.requires_any is None else sorted(op.requires_any)
                            ),
                        }
                    )

            described.append(
                {
                    "name": conn.name,
                    "connector": conn.connector,
                    "owner": conn.owner,
                    "slot_set": slot_set,
                    "ceiling": bool(
                        conn.workspace is not None or conn.allowed_resources is not None
                    ),
                    "operations": ops_list,
                }
            )
        return {"connections": described}
