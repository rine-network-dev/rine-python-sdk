"""``list_agents`` lists the org as the admin tier; an agent-only client lists its own agent."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from rine import RineClient, SyncRineClient
from rine._crypto.keys import save_agent_keys
from rine._principal import agent_principal, org_principal
from rine._utils import from_base64url
from rine.testing import WORLD, write_agent_identity, write_owner

API = "https://rine.network"
AGENT_ID = "11111111-1111-4111-8111-111111111111"


def _serve_agents() -> list[str]:
    """Serve ``GET /agents``; return the principal that signed each listing, in order."""
    listed_by: list[str] = []

    def mint(request: httpx.Request) -> httpx.Response:
        form = dict(pair.split("=", 1) for pair in request.content.decode().split("&"))
        assertion = form["client_assertion"].replace("%2E", ".")
        sub = json.loads(from_base64url(assertion.split(".")[1]))["sub"]
        return httpx.Response(200, json={"access_token": sub, "expires_in": 900})

    def listing(request: httpx.Request) -> httpx.Response:
        listed_by.append(request.headers["Authorization"].removeprefix("Bearer "))
        return httpx.Response(200, json={"items": []})

    respx.post(f"{API}/oauth/token").mock(side_effect=mint)
    respx.get(f"{API}/agents").mock(side_effect=listing)
    return listed_by


@pytest.fixture
def runtime(tmp_path) -> str:
    """A runtime dir holding one agent's keys, beside an owner dir holding the org root."""
    config_dir = str(tmp_path / "runtime")
    write_agent_identity(config_dir, AGENT_ID)
    save_agent_keys(config_dir, AGENT_ID, WORLD.keys(AGENT_ID))
    write_owner(str(tmp_path / "owner"))
    return config_dir


def _sync(runtime: str, tmp_path, *, agent_only: bool) -> SyncRineClient:
    owner = None if agent_only else str(tmp_path / "owner")
    return SyncRineClient(config_dir=runtime, api_url=API, owner_dir=owner, agent_only=agent_only)


@respx.mock
def test_list_agents_when_the_org_root_is_held_then_the_org_signs(runtime, tmp_path):
    listed_by = _serve_agents()

    _sync(runtime, tmp_path, agent_only=False).list_agents()

    assert listed_by == [str(org_principal(WORLD.org_id))]


@respx.mock
def test_list_agents_when_agent_only_then_the_agent_signs(runtime, tmp_path):
    listed_by = _serve_agents()

    _sync(runtime, tmp_path, agent_only=True).list_agents()

    assert listed_by == [str(agent_principal(AGENT_ID))]


@respx.mock
async def test_list_agents_when_async_and_the_org_root_is_held_then_the_org_signs(
    runtime, tmp_path
):
    listed_by = _serve_agents()
    client = RineClient(config_dir=runtime, api_url=API, owner_dir=str(tmp_path / "owner"))

    await client.list_agents()
    await client.close()

    assert listed_by == [str(org_principal(WORLD.org_id))]
