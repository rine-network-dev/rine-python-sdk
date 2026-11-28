"""SDK-side funnel contract: replay the server's hook goldens through ``client.funnel``.

The goldens come from ``tests/contract/test_contract_funnel.py``. ``create`` and ``list`` run at
method level over respx, so the status, the body and the tier enum are parsed by the code a user
calls. ``rine-ts-sdk`` reads the same files through its own schemas, in
``rine-ts-sdk/src/resources/funnel-contract.test.ts``.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from rine import FunnelTier

from ._loader import load

AGENT_ID = "00000000-1111-2222-3333-444444444444"
HOOKS = f"https://rine.network/agents/{AGENT_ID}/funnel/hooks"


@pytest.mark.parametrize(
    ("golden", "name", "tier"),
    [
        ("funnel_hooks_create_201_shared_edge", "github", FunnelTier.SHARED_EDGE),
        ("funnel_hooks_create_201_zero_trust", "stripe", FunnelTier.ZERO_TRUST),
    ],
)
@respx.mock
def test_create_when_replaying_the_golden_then_the_hook_parses_with_its_tier(
    golden, name, tier, sync_client, mock_agent_token
):
    env = load(golden)
    respx.post(HOOKS).mock(return_value=httpx.Response(env["status"], json=env["body"]))

    result = sync_client.funnel.create(AGENT_ID, name, tier=tier)

    assert result.created.hook_name == env["body"]["hook_name"]
    assert result.created.hostname == env["body"]["hostname"]
    assert result.created.termination is tier
    assert str(result.created.agent_id) == env["body"]["agent_id"]
    assert result.created.control_ws_url == env["body"]["control_ws_url"]


@respx.mock
def test_list_when_replaying_the_golden_then_every_item_parses(sync_client, mock_agent_token):
    env = load("funnel_hooks_list_200")
    respx.get(HOOKS).mock(return_value=httpx.Response(env["status"], json=env["body"]))

    hooks = sync_client.funnel.list(AGENT_ID)

    assert [h.hook_name for h in hooks] == [i["hook_name"] for i in env["body"]["items"]]
    assert [h.termination.value for h in hooks] == [i["termination"] for i in env["body"]["items"]]
