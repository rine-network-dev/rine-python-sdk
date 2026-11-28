"""client.funnel create: sync and async clients, through a mocked API."""

from __future__ import annotations

import json
import os
import re

import httpx
import pydantic
import pytest
import respx

from rine import FunnelTier, HookCreateResult
from rine.errors import AuthorizationError, ConflictError

from .funnel_world import AGENT_ID, HOOK, HOOKS, mode, secret_file, store


@pytest.mark.usefixtures("mock_agent_token")
class TestFunnelCreate:
    @respx.mock
    async def test_create_when_accepted_then_stores_a_64_hex_secret_at_0600_in_0700_dirs(
        self, api, tmp_config_dir
    ):
        route = respx.post(HOOKS).mock(
            return_value=httpx.Response(201, json={**HOOK, "agent_id": AGENT_ID})
        )

        result = await api.call("funnel", "create", AGENT_ID, "orders")

        assert isinstance(result, HookCreateResult)
        path = secret_file(tmp_config_dir, "orders")
        assert result.stored_at == path
        assert re.fullmatch(r"[0-9a-f]{64}", result.secret)
        with open(path, "rb") as handle:
            assert handle.read() == result.secret.encode()
        assert mode(path) == 0o600
        assert mode(os.path.join(tmp_config_dir, "funnel")) == 0o700
        assert mode(os.path.dirname(path)) == 0o700
        assert result.created.termination is FunnelTier.SHARED_EDGE
        assert str(result.created.agent_id) == AGENT_ID
        assert json.loads(route.calls[0].request.content) == {"hook_name": "orders", "tier": None}

    @respx.mock
    async def test_create_when_accepted_then_the_secret_is_in_no_repr_or_dump(self, api):
        respx.post(HOOKS).mock(
            return_value=httpx.Response(201, json={**HOOK, "agent_id": AGENT_ID})
        )

        result = await api.call("funnel", "create", AGENT_ID, "orders")

        assert result.secret not in repr(result)
        assert "secret" not in result.model_dump()
        assert result.secret not in result.model_dump_json()

    @respx.mock
    async def test_create_when_no_name_then_names_the_hook_default_and_sends_the_tier(self, api):
        route = respx.post(HOOKS).mock(
            return_value=httpx.Response(
                201, json={**HOOK, "hook_name": "default", "agent_id": AGENT_ID}
            )
        )

        await api.call("funnel", "create", AGENT_ID, tier=FunnelTier.ZERO_TRUST)

        sent = json.loads(route.calls[0].request.content)
        assert sent == {"hook_name": "default", "tier": "zero_trust"}

    @respx.mock
    async def test_create_when_conflict_then_restores_the_prior_secret(self, api, tmp_config_dir):
        respx.post(HOOKS).mock(
            return_value=httpx.Response(409, json={"detail": "Funnel hook already exists"})
        )
        path = store(tmp_config_dir, "orders", "a" * 64)

        with pytest.raises(ConflictError):
            await api.call("funnel", "create", AGENT_ID, "orders")

        with open(path) as handle:
            assert handle.read() == "a" * 64

    @respx.mock
    async def test_create_when_refused_for_a_new_name_then_leaves_no_secret(
        self, api, tmp_config_dir
    ):
        respx.post(HOOKS).mock(return_value=httpx.Response(403, json={"detail": "Tier 1 needed"}))

        with pytest.raises(AuthorizationError, match="Tier 1 needed"):
            await api.call("funnel", "create", AGENT_ID, "orders")

        assert not os.path.exists(secret_file(tmp_config_dir, "orders"))

    @respx.mock
    async def test_create_when_the_reply_does_not_parse_then_the_secret_is_kept(
        self, api, tmp_config_dir
    ):
        respx.post(HOOKS).mock(return_value=httpx.Response(201, json={"hook_name": "orders"}))

        with pytest.raises(pydantic.ValidationError):
            await api.call("funnel", "create", AGENT_ID, "orders")

        with open(secret_file(tmp_config_dir, "orders")) as handle:
            assert re.fullmatch(r"[0-9a-f]{64}", handle.read())

    @respx.mock
    @pytest.mark.parametrize(
        "name", ["ab", "Orders", "a--b", "-ab", "ab-", "a" * 33, "../x", "ab\n"]
    )
    async def test_create_when_name_is_refused_then_no_request_and_no_disk_write(
        self, api, tmp_config_dir, name
    ):
        route = respx.post(HOOKS)

        with pytest.raises(ValueError, match="hook name must"):
            await api.call("funnel", "create", AGENT_ID, name)

        assert not route.called
        assert not os.path.exists(os.path.join(tmp_config_dir, "funnel"))

    @respx.mock
    @pytest.mark.parametrize("bad_id", ["..", "../..", "not-a-uuid", f"{AGENT_ID}\n", ""])
    async def test_create_when_agent_id_is_not_a_uuid_then_no_request_and_no_disk_write(
        self, api, tmp_config_dir, bad_id
    ):
        with pytest.raises(ValueError, match="agent id must be an agent UUID"):
            await api.call("funnel", "create", bad_id, "orders")

        assert not os.path.exists(os.path.join(tmp_config_dir, "funnel"))
