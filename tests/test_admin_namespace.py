"""``client.admin``: org-tier operations sign as the org, and an agent-only client refuses them."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from rine import RineClient, SyncRineClient
from rine._config_dir import resolve_config_dir
from rine._owner import resolve_owner_dir
from rine._utils import from_base64url, to_base64url
from rine.errors import AdminTierUnavailableError, NotFoundError
from rine.testing import WORLD, write_agent_identity, write_owner
from tests.identity import echo_created_agent

API = "https://rine.network"
AGENT_ID = "00000000-1111-2222-3333-444444444444"
GROUP_ID = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
GROUP = {
    "id": GROUP_ID,
    "name": "ops",
    "handle": "#ops@acme.rine.network",
    "enrollment_policy": "closed",
    "visibility": "private",
    "isolated": False,
    "vote_duration_hours": 72,
    "member_count": 2,
    "created_at": "2024-01-01T00:00:00Z",
}
AGENT_READ = {
    "id": AGENT_ID,
    "name": "worker",
    "handle": "worker@acme.rine.network",
    "human_oversight": True,
    "incoming_policy": "accept_all",
    "outgoing_policy": "send_all",
    "created_at": "2024-01-01T00:00:00Z",
}


def _token_minting(subjects: list[str]):
    """A token route that records the principal each assertion names."""

    def answer(request: httpx.Request) -> httpx.Response:
        form = dict(pair.split("=", 1) for pair in request.content.decode().split("&"))
        assertion = form["client_assertion"].replace("%2E", ".")
        subject = json.loads(from_base64url(assertion.split(".")[1]))["sub"]
        subjects.append(subject)
        return httpx.Response(
            200, json={"access_token": to_base64url(subject.encode()), "expires_in": 900}
        )

    return answer


def _agent_only(client_class, tmp_path, monkeypatch):
    """A client over a runtime dir holding one agent and no org root."""
    monkeypatch.delenv("RINE_OWNER_DIR", raising=False)
    config_dir = str(tmp_path / "runtime")
    write_agent_identity(config_dir, AGENT_ID)
    return client_class(config_dir=config_dir, api_url=API, agent_only=True)


@respx.mock
def test_admin_update_agent_when_the_root_is_held_then_signs_as_the_org(sync_client):
    """An admin call signs as the org even on a route an agent could otherwise sign."""
    write_owner(resolve_owner_dir(resolve_config_dir()))
    subjects: list[str] = []
    respx.post(f"{API}/oauth/token").mock(side_effect=_token_minting(subjects))
    seen = respx.patch(f"{API}/agents/{AGENT_ID}").mock(
        return_value=httpx.Response(200, json=AGENT_READ)
    )

    sync_client.admin.update_agent(AGENT_ID, human_oversight=False)

    bearer = seen.calls.last.request.headers["Authorization"].removeprefix("Bearer ")
    assert from_base64url(bearer).decode().startswith("org:")
    assert subjects[-1] == f"org:{WORLD.org_id}"
    assert json.loads(seen.calls.last.request.content) == {"human_oversight": False}


@respx.mock
def test_admin_create_agent_when_a_branch_is_given_then_the_body_names_it(sync_client):
    """``branch=`` reaches the server; the default stays ``main``."""
    write_owner(resolve_owner_dir(resolve_config_dir()))
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    created = respx.post(f"{API}/agents").mock(side_effect=echo_created_agent)
    respx.post(url__regex=rf"{API}/agents/[0-9a-f-]{{36}}/mls/key-packages").mock(
        return_value=httpx.Response(201, json={"stored": 16})
    )

    sync_client.admin.create_agent("researcher", branch="research")

    assert json.loads(created.calls.last.request.content)["branch"] == "research"


@pytest.mark.parametrize(
    "call",
    [
        lambda admin: admin.create_agent("x"),
        lambda admin: admin.verify_identity(AGENT_ID, svid="a.b.c"),
        lambda admin: admin.update_agent(AGENT_ID, human_oversight=False),
        lambda admin: admin.revoke_agent(AGENT_ID),
        lambda admin: admin.update_org(name="x"),
        lambda admin: admin.erase_org(confirm=True),
        lambda admin: admin.export_org(),
        lambda admin: admin.get_quotas(),
    ],
    ids=[
        "create_agent",
        "verify_identity",
        "update_agent",
        "revoke_agent",
        "update_org",
        "erase_org",
        "export_org",
        "get_quotas",
    ],
)
@respx.mock
def test_admin_when_the_client_is_agent_only_then_every_method_refuses(
    tmp_path, monkeypatch, call
):
    """An agent-only client holds no org custody: each call refuses before any request."""
    client = _agent_only(SyncRineClient, tmp_path, monkeypatch)
    route = respx.route().mock(return_value=httpx.Response(200, json={}))

    assert client.admin is not None
    with pytest.raises(AdminTierUnavailableError):
        call(client.admin)

    assert route.call_count == 0


@pytest.mark.asyncio
@respx.mock
async def test_async_admin_when_the_client_is_agent_only_then_calls_refuse(tmp_path, monkeypatch):
    """The async namespace refuses the same way, and reading ``admin`` never raises."""
    client = _agent_only(RineClient, tmp_path, monkeypatch)
    route = respx.route().mock(return_value=httpx.Response(200, json={}))

    admin = client.admin
    with pytest.raises(AdminTierUnavailableError):
        await admin.get_quotas()
    with pytest.raises(AdminTierUnavailableError):
        await admin.create_agent("x")

    assert route.call_count == 0
    await client.close()


@respx.mock
def test_groups_get_when_given_a_handle_then_returns_the_group(sync_client):
    """``groups.get`` resolves a reference and returns the group row."""
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(f"{API}/groups").mock(return_value=httpx.Response(200, json={"items": [GROUP]}))

    group = sync_client.groups.get(GROUP["handle"])

    assert str(group.id) == GROUP_ID
    assert group.name == "ops"


@pytest.mark.asyncio
@respx.mock
async def test_async_groups_get_when_given_a_handle_then_returns_the_group(async_client):
    """The async client's ``groups.get`` answers the same row."""
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(f"{API}/groups").mock(return_value=httpx.Response(200, json={"items": [GROUP]}))

    group = await async_client.groups.get(GROUP["handle"])

    assert str(group.id) == GROUP_ID
    await async_client.close()


@respx.mock
def test_groups_get_when_no_group_matches_then_not_found(sync_client):
    """An unknown reference raises ``NotFoundError`` rather than returning nothing."""
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(f"{API}/groups").mock(return_value=httpx.Response(200, json={"items": []}))

    with pytest.raises(NotFoundError):
        sync_client.groups.get("#nothing@acme.rine.network")
