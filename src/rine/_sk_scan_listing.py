"""The distribution inbox the sender-key scan walks, followed across pages.

The scan used to read one page of 100 and stop. The listing is every
``rine.v1.sender_key_distribution`` the agent was ever sent, read or not, newest
first, so an agent with 101 of them never opened the oldest and no amount of opening
the newer ones moved it up: that key stayed lost. The pass now follows the cursor,
up to :data:`SCAN_MAX_PAGES`, because each row it reaches costs a ``GET`` and a
decrypt and an inbox can hold years of them.

What the bound leaves out is reported, not hidden: the ``unscanned`` count is still
what the server holds beyond the rows read, and a pass with any is still not
complete (:class:`rine._group_recovery.SenderKeyScan`). The TypeScript scan
(``rine-core/src/sender-key-recovery.ts``) still reads one page.

The sync and async walks are hand-mirrored over the shared helpers below, as the
scan itself is.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, NamedTuple

from rine._constants import MessageType
from rine._group_recovery import unscanned_beyond_page

if TYPE_CHECKING:
    from rine._http import AsyncHttpClient, SyncHttpClient

#: Rows asked for per page; the server's own maximum.
SCAN_PAGE_LIMIT = 100

#: Pages one pass reads at most, so a pass opens at most ``500`` rows.
SCAN_MAX_PAGES = 5


class DistributionListing(NamedTuple):
    """The rows one pass will open, and how many the server counts beyond them."""

    items: list[dict[str, Any]]
    unscanned: int


def _params(cursor: str | None) -> dict[str, Any]:
    params: dict[str, Any] = {
        "type": MessageType.SENDER_KEY_DISTRIBUTION,
        "limit": SCAN_PAGE_LIMIT,
    }
    if cursor is not None:
        params["cursor"] = cursor
    return params


def _page(data: Any) -> tuple[list[dict[str, Any]], str | None]:
    """A listing's rows and the cursor of the page after it, in whatever shape it came."""
    if not isinstance(data, dict):
        return list(data), None
    return data.get("items", []), data.get("next_cursor")


def list_distribution_rows_sync(http: SyncHttpClient, agent_id: str) -> DistributionListing:
    """Every distribution row of this agent's inbox up to the bound, newest first."""
    items: list[dict[str, Any]] = []
    first: Any = None
    cursor: str | None = None
    for page_number in range(SCAN_MAX_PAGES):
        data = http.get(f"/agents/{agent_id}/messages", params=_params(cursor))
        if page_number == 0:
            first = data
        rows, cursor = _page(data)
        items.extend(rows)
        if cursor is None:
            break
    return DistributionListing(items, unscanned_beyond_page(first, len(items)))


async def list_distribution_rows(http: AsyncHttpClient, agent_id: str) -> DistributionListing:
    """The coroutine twin of :func:`list_distribution_rows_sync`."""
    items: list[dict[str, Any]] = []
    first: Any = None
    cursor: str | None = None
    for page_number in range(SCAN_MAX_PAGES):
        data = await http.get(f"/agents/{agent_id}/messages", params=_params(cursor))
        if page_number == 0:
            first = data
        rows, cursor = _page(data)
        items.extend(rows)
        if cursor is None:
            break
    return DistributionListing(items, unscanned_beyond_page(first, len(items)))
