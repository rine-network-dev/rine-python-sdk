"""Which tier signs a request: the dir's agent, or the org or branch admin principal.

The twin of ``rine-core/src/route-tier.ts``. A route absent from the catalog signs as the
agent: the server refuses an agent where it should not be, so a gap fails safe.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from rine._actor import AGENT_HEADER
from rine._operation_catalog import load_admin_routes


class Tier(StrEnum):
    """The two principals a config dir can sign a request as."""

    #: The dir's own agent: least privilege, never reads the org root.
    AGENT = "agent"
    #: The org or branch principal (``resolve_auth``, owner-first): loads the root.
    ADMIN = "admin"


@dataclass(frozen=True, slots=True)
class TokenScope:
    """What one request is signed for: its tier and the agents its header and its path name.

    ``path_agent`` is the ``{id}`` of an ``/agents/{id}/...`` path. It acts like ``actor``
    when the config dir holds that agent's keys: an SDK-internal call for a sibling agent
    (its welcomes, its KeyPackages) names it only in the path.
    """

    tier: Tier
    actor: str | None = None
    path_agent: str | None = None


#: The admin tier: the scope of a request that must sign as the org or a branch.
ADMIN_SCOPE = TokenScope(Tier.ADMIN)
#: A request with no actor header on an agent route.
AGENT_SCOPE = TokenScope(Tier.AGENT)


def _segments(path: str) -> list[str]:
    return path.split("/")


def _is_param(part: str) -> bool:
    return len(part) > 2 and part[0] == "{" and part[-1] == "}" and "{" not in part[1:-1]


def _matches(template: list[str], path: list[str]) -> bool:
    return len(template) == len(path) and all(
        part == actual or (_is_param(part) and actual != "")
        for part, actual in zip(template, path, strict=True)
    )


@functools.cache
def _admin_segments() -> tuple[tuple[str, list[str]], ...]:
    return tuple((route.method.value, _segments(route.template)) for route in load_admin_routes())


def _path_only(path: str) -> str:
    """``path`` without its query, fragment and (for an absolute URL) its origin."""
    if path.startswith("http"):
        return urlsplit(path).path
    return path.split("?", 1)[0].split("#", 1)[0]


def route_tier(method: str, path: str) -> Tier:
    """The tier ``(method, path)`` signs as: ADMIN on an admin-route match, else AGENT."""
    verb = method.upper()
    parts = _segments(_path_only(path))
    return (
        Tier.ADMIN
        if any(m == verb and _matches(tpl, parts) for m, tpl in _admin_segments())
        else Tier.AGENT
    )


def _is_key_lookup(method: str, parts: list[str]) -> bool:
    """``GET /agents/{id}/keys``: a public read of published keys, never acting as that agent."""
    return method.upper() == "GET" and parts[3:] == ["keys"]


def request_scope(
    method: str, path: str, headers: dict[str, str], forced: Tier | None = None
) -> TokenScope:
    """The scope one request is signed for.

    ``forced`` wins over the route's tier; the actor is the merged ``X-Rine-Agent`` header,
    matched case-insensitively; ``path_agent`` is the ``{id}`` of an ``/agents/{id}/...`` path,
    except for a key lookup (``GET /agents/{id}/keys``), which acts as nobody.
    """
    want = AGENT_HEADER.lower()
    actor = None
    for name, value in headers.items():
        if name.lower() == want:
            actor = value
    parts = _segments(_path_only(path))
    names_agent = len(parts) > 2 and parts[1] == "agents" and parts[2] != ""
    path_agent = parts[2] if names_agent and not _is_key_lookup(method, parts) else None
    return TokenScope(forced or route_tier(method, path), actor, path_agent)
