"""The generated operation catalog: admin-only routes, and every operation with its tier and risk.

It lists which server routes only the org or a branch may call, and every operation a
surface offers, with the tier it signs as and its risk.

``operation_catalog.json`` is written by ``scripts/gen-operation-catalog.mjs`` from the
TypeScript source of truth (``ADMIN_ROUTES`` in ``rine-core/src/route-tier.ts`` and the
operations in ``rine-core/src/operations/``), and a gate pins the routes to the server's
``principal_policy.POLICY``. This is its typed reader.
"""

from __future__ import annotations

import functools
import json
from dataclasses import dataclass
from enum import StrEnum
from importlib import resources
from typing import Any


class HttpMethod(StrEnum):
    """The verbs a route template names."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


@dataclass(frozen=True, slots=True)
class RouteTemplate:
    """A server route; ``{x}`` in ``template`` matches exactly one path segment."""

    method: HttpMethod
    template: str


@functools.cache
def _document() -> dict[str, Any]:
    """The catalog file, parsed once."""
    text = resources.files("rine").joinpath("operation_catalog.json").read_text("utf-8")
    document: dict[str, Any] = json.loads(text)
    return document


@functools.cache
def load_admin_routes() -> tuple[RouteTemplate, ...]:
    """Every authenticated route no agent principal may call, as the catalog lists them."""
    return tuple(
        RouteTemplate(HttpMethod(row["method"]), row["template"])
        for row in _document()["admin_routes"]
    )


class OpTier(StrEnum):
    """The principal an operation needs: the dir's agent, the org or a branch, or a viewer."""

    AGENT = "agent"
    ADMIN = "admin"
    READER = "reader"


class Risk(StrEnum):
    """What an operation can cost, from least to most."""

    READ = "read"
    SELF_WRITE = "self-write"
    OUTWARD = "outward"
    MONEY = "money"
    IRREVERSIBLE = "irreversible"


@dataclass(frozen=True, slots=True)
class Operation:
    """One action a surface offers; ``mcp`` and ``cli`` name it there, when it has a place."""

    id: str
    tier: OpTier
    risk: Risk
    mcp: str | None
    cli: str | None
    sdk_admin_py: str | None


def parse_operations(rows: list[dict[str, Any]]) -> tuple[Operation, ...]:
    """The operations ``rows`` describe. An unknown tier or risk raises ``ValueError``."""
    return tuple(
        Operation(
            id=row["id"],
            tier=OpTier(row["tier"]),
            risk=Risk(row["risk"]),
            mcp=row["mcp"],
            cli=row["cli"],
            sdk_admin_py=row["sdk_admin_py"],
        )
        for row in rows
    )


@functools.cache
def load_operations() -> tuple[Operation, ...]:
    """Every operation, ordered by id."""
    return parse_operations(_document()["operations"])


def operation_by_mcp(tool: str) -> Operation | None:
    """The operation an MCP tool runs, or ``None`` for a name the catalog does not know."""
    return next((op for op in load_operations() if op.mcp == tool), None)
