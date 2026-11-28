"""Per-operation signing: an agent route signs as the agent, an admin route as the org."""

from __future__ import annotations

import json
import os
import pathlib

import httpx
import pytest

from rine._config_location import PROFILES_FILE
from rine._custody import resolve_auth
from rine._http import SyncHttpClient
from rine._operation_catalog import load_admin_routes
from rine._principal import agent_principal, branch_principal, org_principal
from rine._profiles import add_profile_if_absent
from rine._route_tier import Tier, route_tier
from rine._types import Profile
from rine._utils import from_base64url, to_base64url
from rine.errors import AdminTierUnavailableError
from rine.testing import WORLD, write_agent_identity, write_owner

API = "https://rine.network"
AGENT_ID = "00000000-1111-2222-3333-444444444444"
SIBLING_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
AGENT_ROUTE = f"/agents/{AGENT_ID}/messages"
ADMIN_ROUTE = "/agents"  # POST /agents provisions an agent: an org-admin operation


class _Server:
    """A token endpoint that names the principal it signed for, and an API that echoes it."""

    def __init__(self) -> None:
        self.minted: list[str] = []
        self.seen: list[str] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/token":
            form = dict(pair.split("=", 1) for pair in request.content.decode().split("&"))
            assertion = form["client_assertion"].replace("%2E", ".")
            claims = json.loads(from_base64url(assertion.split(".")[1]))
            self.minted.append(claims["sub"])
            token = to_base64url(claims["sub"].encode())
            return httpx.Response(200, json={"access_token": token, "expires_in": 900})
        bearer = request.headers["Authorization"].removeprefix("Bearer ")
        self.seen.append(from_base64url(bearer).decode())
        return httpx.Response(200, json={"ok": True})


@pytest.fixture
def server() -> _Server:
    """A fresh fake server."""
    return _Server()


def _client(server: _Server, config_dir: str, owner_dir: str | None, **kwargs) -> SyncHttpClient:
    return SyncHttpClient(
        config_dir=config_dir,
        api_url=API,
        http_client=httpx.Client(transport=httpx.MockTransport(server.handle)),
        owner_dir=owner_dir,
        agent_only=owner_dir is None,
        **kwargs,
    )


@pytest.fixture
def dirs(tmp_path) -> tuple[str, str]:
    """A runtime dir holding one agent, and an owner dir holding the org root."""
    runtime = str(tmp_path / "runtime")
    owner = str(tmp_path / "owner")
    write_agent_identity(runtime, AGENT_ID)
    write_owner(owner)
    return runtime, owner


def test_request_when_route_is_an_agent_route_and_the_root_is_present_then_signs_as_the_agent(
    server, dirs
):
    """Request route is an agent route and the root is present: signs as the agent."""
    runtime, owner = dirs
    client = _client(server, runtime, owner)

    assert client.get(AGENT_ROUTE) == {"ok": True}

    assert server.seen == [str(agent_principal(AGENT_ID))]


def test_request_when_route_is_an_admin_route_then_signs_as_the_org(server, dirs):
    """Request route is an admin route: signs as the org."""
    runtime, owner = dirs
    client = _client(server, runtime, owner)

    client.post(ADMIN_ROUTE, json_body={})

    assert server.seen == [str(org_principal(WORLD.org_id))]


def test_request_when_a_sibling_agent_is_named_then_the_admin_tier_signs(server, dirs):
    """Request a sibling agent is named: the admin tier signs."""
    runtime, owner = dirs
    client = _client(server, runtime, owner, agent_id=SIBLING_ID)

    client.get(f"/agents/{SIBLING_ID}/messages")

    assert server.seen == [str(org_principal(WORLD.org_id))]


def test_request_when_the_dirs_own_agent_is_named_then_the_agent_signs(server, dirs):
    """Request the dirs own agent is named: the agent signs."""
    runtime, owner = dirs
    client = _client(server, runtime, owner, agent_id=AGENT_ID)

    client.get(AGENT_ROUTE)

    assert server.seen == [str(agent_principal(AGENT_ID))]


def test_request_when_the_actor_header_is_cased_differently_then_it_still_names_the_agent(
    server, dirs
):
    """Request the actor header is cased differently: it still names the agent."""
    runtime, owner = dirs
    client = _client(server, runtime, owner)

    client.get(AGENT_ROUTE, extra_headers={"x-rine-agent": SIBLING_ID})

    assert server.seen == [str(org_principal(WORLD.org_id))]


def test_request_when_agent_only_and_the_route_is_admin_then_raises_and_mints_nothing(
    server, dirs
):
    """Request agent only and the route is admin: raises and mints nothing."""
    runtime, _ = dirs
    client = _client(server, runtime, None)

    with pytest.raises(AdminTierUnavailableError):
        client.post(ADMIN_ROUTE, json_body={})

    assert server.minted == []
    assert server.seen == []


def test_request_when_agent_only_and_a_sibling_id_is_named_then_the_refusal_names_both(
    server, dirs
):
    """The refusal names the dir's own agent (its id, with no handle on record) and the sibling."""
    runtime, _ = dirs
    client = _client(server, runtime, None)

    with pytest.raises(AdminTierUnavailableError) as refused:
        client.get(AGENT_ROUTE, extra_headers={"x-rine-agent": SIBLING_ID})

    assert str(refused.value) == (
        f"This client acts only as {AGENT_ID}; "
        f"the configured agent {SIBLING_ID} is not that agent."
    )
    assert server.seen == []


def test_request_when_agent_only_and_a_bare_name_is_named_then_the_refusal_asks_for_a_handle(
    server, dirs
):
    """An agent-only client holds no roster, so a bare name cannot be checked."""
    runtime, _ = dirs
    client = _client(server, runtime, None)

    with pytest.raises(AdminTierUnavailableError) as refused:
        client.get(AGENT_ROUTE, extra_headers={"x-rine-agent": "billing"})

    assert refused.value.unverified is True
    assert str(refused.value) == (
        f"This client acts only as {AGENT_ID}; an agent-only client checks an agent by "
        "handle or UUID, so give one of those instead of billing."
    )
    assert server.seen == []


def test_request_when_agent_only_and_the_dir_records_a_handle_then_the_refusal_names_the_handle(
    server, dirs
):
    """The signer's refusal names the own agent by its identity.json handle, like the roster's."""
    runtime, _ = dirs
    pathlib.Path(runtime, "identity.json").write_text(
        json.dumps(
            {
                "home": runtime,
                "created_at": "2026-11-20T00:00:00Z",
                "handle": "bot@acme.rine.network",
            }
        )
    )
    client = _client(server, runtime, None)

    with pytest.raises(AdminTierUnavailableError) as refused:
        client.get(AGENT_ROUTE, extra_headers={"x-rine-agent": SIBLING_ID})

    assert refused.value.own_agent == "bot@acme.rine.network"


def test_request_when_agent_only_and_the_route_is_an_agent_route_then_signs_as_the_agent(
    server, dirs
):
    """Request agent only and the route is an agent route: signs as the agent."""
    runtime, _ = dirs
    client = _client(server, runtime, None)

    client.get(AGENT_ROUTE)

    assert server.seen == [str(agent_principal(AGENT_ID))]


def test_request_when_the_owner_dir_is_empty_then_an_agent_route_never_needs_a_root(
    server, tmp_path
):
    """Request the owner dir is empty: an agent route never needs a root."""
    runtime = str(tmp_path / "runtime")
    write_agent_identity(runtime, AGENT_ID)
    client = _client(server, runtime, str(tmp_path / "no-owner"))

    client.get(AGENT_ROUTE)

    assert server.seen == [str(agent_principal(AGENT_ID))]


def test_request_when_both_tiers_are_used_then_each_principal_mints_its_own_token(server, dirs):
    """Request both tiers are used: each principal mints its own token."""
    runtime, owner = dirs
    client = _client(server, runtime, owner)

    client.get(AGENT_ROUTE)
    client.post(ADMIN_ROUTE, json_body={})
    client.get(AGENT_ROUTE)
    client.post(ADMIN_ROUTE, json_body={})

    assert sorted(server.minted) == sorted(
        [str(agent_principal(AGENT_ID)), str(org_principal(WORLD.org_id))]
    )


def test_resolve_auth_when_agent_only_and_the_dir_holds_a_delegate_profile_then_none(tmp_path):
    """Resolve auth agent only and the dir holds a delegate profile: none."""
    runtime = str(tmp_path / "runtime")
    add_profile_if_absent(
        runtime,
        "default",
        Profile(
            org_id=WORLD.org_id,
            principal=str(branch_principal(WORLD.org_id, "main")),
            branch="main",
        ),
    )
    assert os.path.isfile(os.path.join(runtime, PROFILES_FILE))

    assert resolve_auth(runtime, None) is None


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/agents"),
        ("PATCH", "/agents/abc"),
        ("DELETE", "/agents/abc"),
        ("GET", "/agents/abc/suspension"),
        ("DELETE", "/orgs/abc"),
        ("GET", "/orgs/abc/export"),
        ("POST", "/orgs/me/branches/main/suspend"),
        ("GET", "/org/events?after=5"),
        ("get", "/org"),
    ],
)
def test_route_tier_when_the_route_is_an_admin_operation_then_admin(method, path):
    """Route tier the route is an admin operation: admin."""
    assert route_tier(method, path) is Tier.ADMIN


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/agents"),
        ("GET", "/agents/abc"),
        ("GET", "/agents/abc/messages"),
        ("POST", "/agents/abc/messages/mark-delivered"),
        ("GET", "/orgs/me/branches/main/escrow-key"),
        ("POST", "/messages"),
        ("GET", "/whoami"),
        ("POST", "/org"),
        ("GET", "/org/"),
        ("DELETE", "/agents/"),
        ("GET", "/not-a-route"),
    ],
)
def test_route_tier_when_the_route_is_not_an_admin_operation_then_agent(method, path):
    """Route tier the route is not an admin operation: agent."""
    assert route_tier(method, path) is Tier.AGENT


def test_route_tier_when_given_every_catalog_template_then_each_is_admin():
    """Route tier given every catalog template: each is admin."""
    routes = load_admin_routes()

    assert routes
    assert all(route_tier(r.method.value, r.template) is Tier.ADMIN for r in routes)
