"""client.funnel list and delete: sync and async clients, through a mocked API."""

from __future__ import annotations

import os
import re

import httpx
import pytest
import respx

from rine import FunnelTier, HookRead
from rine._funnel_create import hook_secret_transaction
from rine.errors import HookCreateInProgressError, HookSecretPurgeError, NotFoundError

from .funnel_world import AGENT_ID, HOOK, HOOKS, store


@pytest.mark.usefixtures("mock_agent_token")
class TestFunnelList:
    @respx.mock
    async def test_list_when_hooks_exist_then_returns_hook_reads(self, api):
        route = respx.get(HOOKS).mock(
            return_value=httpx.Response(200, json={"items": [HOOK], "total": 1})
        )

        hooks = await api.call("funnel", "list", AGENT_ID)

        assert [type(hook) for hook in hooks] == [HookRead]
        assert hooks[0].hook_name == "orders"
        assert hooks[0].termination is FunnelTier.SHARED_EDGE
        assert route.calls[0].request.url.query == b""

    @respx.mock
    async def test_list_when_the_tier_is_unknown_then_it_is_kept_as_the_servers_string(self, api):
        item = {**HOOK, "termination": "quantum_edge"}
        respx.get(HOOKS).mock(return_value=httpx.Response(200, json={"items": [item]}))

        hooks = await api.call("funnel", "list", AGENT_ID)

        assert hooks[0].termination == "quantum_edge"

    @respx.mock
    async def test_list_when_inactive_requested_then_sends_the_flag(self, api):
        route = respx.get(HOOKS).mock(
            return_value=httpx.Response(200, json={"items": [], "total": 0})
        )

        await api.call("funnel", "list", AGENT_ID, include_inactive=True)

        assert route.calls[0].request.url.query == b"include_inactive=true"

    @respx.mock
    async def test_list_when_agent_id_is_not_a_uuid_then_raises_before_any_request(self, api):
        with pytest.raises(ValueError, match="agent id must be an agent UUID"):
            await api.call("funnel", "list", "../x")


@pytest.mark.usefixtures("mock_agent_token")
class TestFunnelDelete:
    @respx.mock
    @pytest.mark.parametrize("name", ["orders", "ab"])
    async def test_delete_when_accepted_then_removes_the_local_secret(
        self, api, tmp_config_dir, name
    ):
        route = respx.delete(f"{HOOKS}/{name}").mock(return_value=httpx.Response(204))
        path = store(tmp_config_dir, name, "a" * 64)

        await api.call("funnel", "delete", AGENT_ID, name)

        assert route.called
        assert not os.path.exists(path)

    @respx.mock
    async def test_delete_when_hook_is_unknown_then_raises_and_keeps_the_secret(
        self, api, tmp_config_dir
    ):
        respx.delete(f"{HOOKS}/orders").mock(
            return_value=httpx.Response(404, json={"detail": "Funnel hook not found"})
        )
        path = store(tmp_config_dir, "orders", "a" * 64)

        with pytest.raises(NotFoundError):
            await api.call("funnel", "delete", AGENT_ID, "orders")

        assert os.path.exists(path)

    @respx.mock
    async def test_delete_when_the_secret_cannot_be_removed_then_the_error_says_so(
        self, api, tmp_config_dir, monkeypatch
    ):
        respx.delete(f"{HOOKS}/orders").mock(return_value=httpx.Response(204))
        path = store(tmp_config_dir, "orders", "a" * 64)

        unlink = os.unlink

        def refuse(target):
            if target != path:
                return unlink(target)
            raise PermissionError(13, "Permission denied", target)

        monkeypatch.setattr(os, "unlink", refuse)

        with pytest.raises(HookSecretPurgeError) as raised:
            await api.call("funnel", "delete", AGENT_ID, "orders")

        assert raised.value.path == path
        assert str(raised.value).startswith(
            f"Hook 'orders' was deleted on the server, but its local secret at {path} "
            "could not be removed: "
        )

    @respx.mock
    async def test_delete_when_a_create_of_the_name_is_running_then_it_fails_and_keeps_the_secret(
        self, api, tmp_config_dir
    ):
        route = respx.delete(f"{HOOKS}/orders")

        with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders") as created:
            with pytest.raises(HookCreateInProgressError):
                await api.call("funnel", "delete", AGENT_ID, "orders")

            assert os.path.exists(created.stored_at)

        assert not route.called

    @respx.mock
    async def test_delete_when_name_is_refused_then_raises_before_any_request(self, api):
        route = respx.delete(re.compile(r".*/funnel/hooks/.*"))

        with pytest.raises(ValueError, match="hook name must"):
            await api.call("funnel", "delete", AGENT_ID, "../orders")

        assert not route.called
