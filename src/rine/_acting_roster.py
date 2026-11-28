"""Which agents a name is resolved against, and whether the agent tier's own list is enough.

The twin of ``rine-core/src/acting-roster.ts``. The clients keep only the ``GET /agents``
call; what the answer means is decided here.
"""

from __future__ import annotations

from typing import Any

from rine._actor import local_agent
from rine._resolve import find_in_agents, is_uuid
from rine._route_tier import Tier
from rine.errors import AdminTierUnavailableError


def roster_items(data: Any) -> list[dict[str, Any]]:
    """The agent dicts of a ``GET /agents`` answer, paged or bare."""
    items: list[dict[str, Any]] = data.get("items", data) if isinstance(data, dict) else data
    return items


def org_roster_tier(*, agent_only: bool) -> Tier | None:
    """The tier of the ``GET /agents`` that lists the org's agents.

    Only the admin tier lists every agent of the org; the agent tier lists just itself.
    An agent-only client has no admin tier, so its lookup keeps the route's own tier.
    """
    return None if agent_only else Tier.ADMIN


def own_roster_answers(
    roster: list[dict[str, Any]],
    named: str | None,
    *,
    signs_as_agent: bool,
    agent_only: bool,
    config_dir: str,
) -> bool:
    """Whether the agent-tier ``GET /agents`` already answers the actor ladder.

    An agent lists only itself, so it answers when nobody is named, when the value is an
    id, or when it matches the dir's own agent. A sibling or any other value needs the
    org's list, which is the admin tier: acting as a sibling is an admin act, so an
    agent-only client, which has no admin tier, refuses it. A dir whose identity is not
    an agent already got the org's list.

    Raises:
        AdminTierUnavailableError: The client is ``agent_only`` and ``named`` is not
            its own agent.
    """
    if named is None or is_uuid(named) or not signs_as_agent:
        return True
    if find_in_agents(roster, named) is not None:
        return True
    if agent_only:
        own = local_agent(config_dir, roster[0]["id"]).label if roster else None
        raise AdminTierUnavailableError(own_agent=own, named=named)
    return False
