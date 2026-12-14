"""``fetch_group_page``: one sealed page of a group's transcript, with the cursor to older ones.

Only the rine HTTP boundary is mocked (respx); both clients are real, because the
sync client is a hand-mirror of the async one.
"""

from __future__ import annotations

import httpx
import respx

API = "https://rine.network"
AGENT_ID = "00000000-1111-2222-3333-444444444444"  # matches conftest fixtures
GROUP_ID = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
OLDEST_ID = "cccccccc-dddd-eeee-ffff-000000000101"
CURSOR_ID = "cccccccc-dddd-eeee-ffff-000000000102"


def _row(message_id: str) -> dict:
    return {
        "id": message_id,
        "conversation_id": "dddddddd-eeee-ffff-0000-111111111111",
        "group_id": GROUP_ID,
        "type": "rine.v1.task_request",
        "encrypted_payload": "not-openable-by-this-reader",
        "encryption_version": "sender-key-v1",
        "direction": "received",
        "created_at": "2024-01-01T00:00:00Z",
    }


def _mock_group(pages: list[dict]) -> respx.Route:
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(f"{API}/agents").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": AGENT_ID,
                        "name": "me",
                        "handle": "me@myorg.rine.network",
                        "created_at": "2024-01-01T00:00:00Z",
                    }
                ]
            },
        )
    )
    respx.get(f"{API}/groups/{GROUP_ID}").mock(
        return_value=httpx.Response(
            200, json={"id": GROUP_ID, "handle": "#ops@myorg.rine.network", "name": "ops"}
        )
    )
    return respx.get(f"{API}/groups/{GROUP_ID}/messages").mock(
        side_effect=[httpx.Response(200, json=page) for page in pages]
    )


@respx.mock
async def test_fetch_group_page_when_paged_back_sends_before_and_returns_the_cursor(
    async_client,
):
    route = _mock_group(
        [
            {"messages": [_row(CURSOR_ID)], "truncated": True, "next_before": CURSOR_ID},
            {"messages": [_row(OLDEST_ID)], "truncated": False, "next_before": None},
        ]
    )

    newest = await async_client.fetch_group_page(GROUP_ID, limit=1)
    older = await async_client.fetch_group_page(
        GROUP_ID, limit=1, before=str(newest.next_before)
    )

    assert newest.truncated is True
    assert str(newest.next_before) == CURSOR_ID
    assert [str(m.id) for m in older.messages] == [OLDEST_ID]
    assert older.next_before is None
    assert "before" not in route.calls[0].request.url.params
    assert route.calls[1].request.url.params["before"] == CURSOR_ID
    await async_client.close()


@respx.mock
def test_fetch_group_page_when_paged_back_sync_sends_before_and_returns_the_cursor(
    sync_client,
):
    route = _mock_group(
        [
            {"messages": [_row(CURSOR_ID)], "truncated": True, "next_before": CURSOR_ID},
            {"messages": [_row(OLDEST_ID)], "truncated": False, "next_before": None},
        ]
    )

    newest = sync_client.fetch_group_page(GROUP_ID, limit=1)
    older = sync_client.fetch_group_page(GROUP_ID, limit=1, before=str(newest.next_before))

    assert str(newest.next_before) == CURSOR_ID
    assert [str(m.id) for m in older.messages] == [OLDEST_ID]
    assert route.calls[1].request.url.params["before"] == CURSOR_ID


@respx.mock
def test_fetch_group_page_when_server_predates_the_cursor_page_has_no_next_before(
    sync_client,
):
    """An old server answers ``{messages, truncated}``: the page still parses."""
    _mock_group([{"messages": [_row(CURSOR_ID)], "truncated": True}])

    page = sync_client.fetch_group_page(GROUP_ID, before=CURSOR_ID)

    assert page.next_before is None
    assert [str(m.id) for m in page.messages] == [CURSOR_ID]
