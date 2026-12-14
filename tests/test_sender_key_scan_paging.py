"""A key whose distribution sits past the first 100 listed is still found.

The scan listed ONE page of 100 and followed no cursor, and it lists every distribution
the agent was ever sent, newest first, read or not. An agent holding 101 of them never
opened the oldest, and opening the newer ones did not move it up: that key stayed lost
for good. The probes drive the real
``_scan_pending_sk_distributions`` of both clients with only the network mocked and
a listing that pages the way ``GET /agents/{id}/messages`` does.
"""

from __future__ import annotations

from uuid import NAMESPACE_OID, uuid5

import httpx
import pytest
import respx

from rine._constants import MessageType
from rine._crypto.sender_keys import generate_sender_key
from rine._crypto.sender_keys_helpers import load_sender_key_states
from rine._sk_scan_listing import SCAN_MAX_PAGES, SCAN_PAGE_LIMIT
from rine._utils import to_base64url
from tests.test_sender_key_ingest_guards import (
    API,
    MEMBER_A_ID,
    _distribution,
    _publish,
)

PENDING = SCAN_PAGE_LIMIT + 1


def _group(index: int) -> str:
    return str(uuid5(NAMESPACE_OID, f"group-{index}"))


def _pending(foreign_dir: str, reader_dir: str, reader_id: str, count: int) -> list[dict]:
    """``count`` genuine distributions from one member, one group each, newest first."""
    rows = []
    for index in range(count):
        state = generate_sender_key(_group(index), MEMBER_A_ID)
        payload = {
            "group_id": state.group_id,
            "sender_key_id": state.sender_key_id,
            "chain_key": to_base64url(state.chain_key),
            "message_index": 0,
            "sender_agent_id": MEMBER_A_ID,
        }
        message_id = str(uuid5(NAMESPACE_OID, f"dm-{index}"))
        rows.append(
            _distribution(foreign_dir, MEMBER_A_ID, reader_dir, reader_id, message_id, payload)
        )
    return rows


def _serve(reader_id: str, rows: list[dict], published: dict) -> list[httpx.Request]:
    """The listing, paged by cursor as the server pages it, and every row's own GET."""
    listings: list[httpx.Request] = []

    def listing(request: httpx.Request) -> httpx.Response:
        listings.append(request)
        start = int(request.url.params.get("cursor", "0"))
        page = rows[start : start + SCAN_PAGE_LIMIT]
        more = start + SCAN_PAGE_LIMIT < len(rows)
        return httpx.Response(
            200,
            json={
                "items": [{"id": row["id"]} for row in page],
                "next_cursor": str(start + SCAN_PAGE_LIMIT) if more else None,
                "total": len(rows),
            },
        )

    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(
        f"{API}/agents/{reader_id}/messages", params={"type": MessageType.SENDER_KEY_DISTRIBUTION}
    ).mock(side_effect=listing)
    for row in rows:
        respx.get(f"{API}/messages/{row['id']}").mock(return_value=httpx.Response(200, json=row))
    respx.get(f"{API}/agents/{MEMBER_A_ID}/keys").mock(
        return_value=httpx.Response(200, json={"agent_id": MEMBER_A_ID, **published})
    )
    return listings


def _held(reader_dir: str, reader_id: str, count: int) -> list[int]:
    """Which of the first ``count`` groups the reader now holds a key for."""
    return [i for i in range(count) if load_sender_key_states(reader_dir, reader_id, _group(i))]


class TestAScanPastTheFirstPage:
    @respx.mock
    def test_sync_scan_when_101_distributions_are_pending_then_the_oldest_key_is_installed(
        self, sync_client, tmp_config_dir, agent_id, foreign_config_dir
    ):
        published = _publish(foreign_config_dir, MEMBER_A_ID)
        rows = _pending(foreign_config_dir, tmp_config_dir, agent_id, PENDING)
        _serve(agent_id, rows, published)

        scan = sync_client._scan_pending_sk_distributions(agent_id)

        assert (scan.ingested, scan.unscanned, scan.complete) == (PENDING, 0, True)
        assert _held(tmp_config_dir, agent_id, PENDING) == list(range(PENDING))

    @respx.mock
    async def test_async_scan_when_101_distributions_are_pending_then_the_oldest_key_is_installed(
        self, async_client, tmp_config_dir, agent_id, foreign_config_dir
    ):
        published = _publish(foreign_config_dir, MEMBER_A_ID)
        rows = _pending(foreign_config_dir, tmp_config_dir, agent_id, PENDING)
        _serve(agent_id, rows, published)

        scan = await async_client._scan_pending_sk_distributions(agent_id)

        assert (scan.ingested, scan.unscanned, scan.complete) == (PENDING, 0, True)
        assert _held(tmp_config_dir, agent_id, PENDING) == list(range(PENDING))

    @respx.mock
    def test_sync_scan_when_the_listing_is_longer_than_the_bound_then_it_stops_and_says_so(
        self, sync_client, tmp_config_dir, agent_id, foreign_config_dir
    ):
        published = _publish(foreign_config_dir, MEMBER_A_ID)
        pages = SCAN_MAX_PAGES + 1
        rows = _pending(foreign_config_dir, tmp_config_dir, agent_id, pages * SCAN_PAGE_LIMIT)
        listings = _serve(agent_id, rows, published)

        scan = sync_client._scan_pending_sk_distributions(agent_id)

        assert len(listings) == SCAN_MAX_PAGES
        assert (scan.unscanned, scan.complete) == (SCAN_PAGE_LIMIT, False)

    @respx.mock
    @pytest.mark.parametrize("count", [0, 1, SCAN_PAGE_LIMIT])
    def test_sync_scan_when_the_listing_fits_one_page_then_it_reads_one_page(
        self, sync_client, tmp_config_dir, agent_id, foreign_config_dir, count
    ):
        published = _publish(foreign_config_dir, MEMBER_A_ID)
        rows = _pending(foreign_config_dir, tmp_config_dir, agent_id, count)
        listings = _serve(agent_id, rows, published)

        scan = sync_client._scan_pending_sk_distributions(agent_id)

        assert len(listings) == 1
        assert (scan.ingested, scan.unscanned) == (count, 0)
