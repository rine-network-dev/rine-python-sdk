"""client.webhooks.update: sync and async clients, through a mocked API."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from .funnel_world import AGENT_ID

WEBHOOK_ID = "11111111-2222-3333-4444-555555555555"
URL = f"https://rine.network/webhooks/{WEBHOOK_ID}"
_WEBHOOK = {
    "id": WEBHOOK_ID,
    "agent_id": AGENT_ID,
    "url": "https://example.com/webhook",
    "active": True,
    "created_at": "2024-01-01T00:00:00Z",
}


@pytest.mark.usefixtures("mock_agent_token")
class TestWebhookUpdate:
    @respx.mock
    async def test_update_when_events_given_then_active_is_not_sent(self, api):
        route = respx.patch(URL).mock(return_value=httpx.Response(200, json=_WEBHOOK))

        await api.call("webhooks", "update", WEBHOOK_ID, events=["message.received"])

        assert json.loads(route.calls[0].request.content) == {"events": ["message.received"]}

    @respx.mock
    @pytest.mark.parametrize("cleared", [None, []])
    async def test_update_when_events_cleared_then_sends_the_value(self, api, cleared):
        route = respx.patch(URL).mock(return_value=httpx.Response(200, json=_WEBHOOK))

        await api.call("webhooks", "update", WEBHOOK_ID, events=cleared)

        assert json.loads(route.calls[0].request.content) == {"events": cleared}

    @respx.mock
    async def test_update_when_active_and_events_given_then_sends_both(self, api):
        route = respx.patch(URL).mock(return_value=httpx.Response(200, json=_WEBHOOK))

        await api.call("webhooks", "update", WEBHOOK_ID, active=False, events=["a"])

        assert json.loads(route.calls[0].request.content) == {"active": False, "events": ["a"]}

    @respx.mock
    async def test_update_when_nothing_given_then_raises_before_any_request(self, api):
        route = respx.patch(URL)

        with pytest.raises(ValueError, match="Nothing to update: send active, events or both"):
            await api.call("webhooks", "update", WEBHOOK_ID)

        assert not route.called
