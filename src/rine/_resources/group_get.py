"""Reading one group by the name a caller has for it.

``list`` answers every group the key can see; ``get`` answers the one a reference
names. The reference walks the same ladder every group verb walks
(:func:`rine._recipient_ladder.group_ladder`), so a handle, a bare name and a UUID
all work, and the row it lands on is the one the resolve already read.
"""

from __future__ import annotations

from typing import Any

from rine.types import GroupRead


def get_group(client: Any, group_ref: str, *, agent: str | None) -> GroupRead:
    """Read the group ``group_ref`` names (sync)."""
    target = client.resolve_group(group_ref, agent)
    return GroupRead.model_validate(target.row)


async def get_group_async(client: Any, group_ref: str, *, agent: str | None) -> GroupRead:
    """Read the group ``group_ref`` names (async)."""
    target = await client.resolve_group(group_ref, agent)
    return GroupRead.model_validate(target.row)
