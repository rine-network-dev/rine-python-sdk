"""Which principal lists the agents when the actor is resolved, replayed from the shared vectors.

A dir that holds one agent lists only that agent as itself. The org's list is the admin
tier, so it is read only for a value that names an agent other than the dir's own, and an
agent-only client refuses such a value. The TypeScript twin replays the same file:
``rine-core/test/acting-roster.test.ts``.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from rine import SyncRineClient
from rine._crypto.keys import save_agent_keys
from rine._principal import agent_principal, org_principal
from rine._utils import from_base64url
from rine.errors import AdminTierUnavailableError, NotFoundError, sibling_refusal
from rine.testing import WORLD, write_agent_identity, write_owner

API = "https://rine.network"
_SHARED = json.loads(
    (Path(__file__).parents[2] / "rine-core/test/fixtures/actor-roster-vectors.json").read_text()
)
OWN, SIBLING = _SHARED["own"], _SHARED["sibling"]
VECTORS = _SHARED["vectors"]


def _agent_row(agent: dict[str, str]) -> dict[str, str]:
    return {**agent, "created_at": "2026-01-01T00:00:00Z"}


def _serve_roster() -> list[str]:
    """Serve ``GET /agents`` as the server does; return who signed each listing, in order.

    An agent principal sees only itself; the org sees both agents.
    """
    listed_by: list[str] = []

    def mint(request: httpx.Request) -> httpx.Response:
        form = dict(pair.split("=", 1) for pair in request.content.decode().split("&"))
        assertion = form["client_assertion"].replace("%2E", ".")
        sub = json.loads(from_base64url(assertion.split(".")[1]))["sub"]
        return httpx.Response(200, json={"access_token": sub, "expires_in": 900})

    def listing(request: httpx.Request) -> httpx.Response:
        principal = request.headers["Authorization"].removeprefix("Bearer ")
        listed_by.append(principal)
        rows = [OWN] if str(agent_principal(OWN["id"])) in principal else [OWN, SIBLING]
        return httpx.Response(200, json={"items": [_agent_row(row) for row in rows]})

    respx.post(f"{API}/oauth/token").mock(side_effect=mint)
    respx.get(f"{API}/agents").mock(side_effect=listing)
    return listed_by


@pytest.fixture
def runtime(tmp_path) -> str:
    """A runtime dir holding the own agent's keys, beside an owner dir holding the org root."""
    config_dir = str(tmp_path / "runtime")
    write_agent_identity(config_dir, OWN["id"])
    save_agent_keys(config_dir, OWN["id"], WORLD.keys(OWN["id"]))
    _write_identity_json(config_dir, OWN["handle"])
    write_owner(str(tmp_path / "owner"))
    return config_dir


def _write_identity_json(config_dir: str, handle: str | None) -> None:
    body = {"home": config_dir, "created_at": "2026-11-20T00:00:00Z"}
    if handle is not None:
        body["handle"] = handle
    (Path(config_dir) / "identity.json").write_text(json.dumps(body))


def _client(
    runtime: str, tmp_path, *, agent_only: bool = False, agent: str | None = None
) -> SyncRineClient:
    owner = None if agent_only else str(tmp_path / "owner")
    return SyncRineClient(
        config_dir=runtime, api_url=API, owner_dir=owner, agent_only=agent_only, agent=agent
    )


@respx.mock
@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_resolve_agent_id_when_given_a_shared_vector_then_it_matches_the_ts_twin(
    vector, runtime, tmp_path
):
    """Who signs the agent listing, and who the value resolves to, as the vector says."""
    listed_by = _serve_roster()
    client = _client(runtime, tmp_path)

    if vector["resolvesTo"] == "refused":
        with pytest.raises(NotFoundError):
            client._resolve_agent_id(vector["named"])
    else:
        want = OWN if vector["resolvesTo"] == "own" else SIBLING
        assert client._resolve_agent_id(vector["named"]) == want["id"]

    assert (str(org_principal(WORLD.org_id)) in listed_by) is vector["adminLookup"]


@respx.mock
@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_resolve_agent_id_when_agent_only_and_given_a_shared_vector_then_it_matches_the_ts_twin(
    vector, runtime, tmp_path
):
    """An agent-only client resolves its own agent and refuses a sibling like the TS twin."""
    listed_by = _serve_roster()
    client = _client(runtime, tmp_path, agent_only=True)

    if vector["agentOnlyResolvesTo"] == "refused":
        with pytest.raises(AdminTierUnavailableError):
            client._resolve_agent_id(vector["named"])
    else:
        want = OWN if vector["agentOnlyResolvesTo"] == "own" else SIBLING
        assert client._resolve_agent_id(vector["named"]) == want["id"]

    assert str(org_principal(WORLD.org_id)) not in listed_by


@respx.mock
@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_resolve_agent_id_when_agent_only_and_given_at_construction_then_it_matches_the_vector(
    vector, runtime, tmp_path
):
    """The constructor rung runs the same resolver as an explicit value, padded rows included."""
    _serve_roster()
    client = _client(runtime, tmp_path, agent_only=True, agent=vector["named"])

    if vector["agentOnlyResolvesTo"] == "refused":
        with pytest.raises(AdminTierUnavailableError) as refused:
            client._resolve_agent_id(None)
        assert str(refused.value) == (
            f"This client acts only as {OWN['handle']}; "
            f"the configured agent {vector['named'].strip()} is not that agent."
        )
    else:
        want = OWN if vector["agentOnlyResolvesTo"] == "own" else SIBLING
        assert client._resolve_agent_id(None) == want["id"]


@respx.mock
def test_resolve_agent_id_when_a_sibling_is_named_then_the_refusal_names_the_identity_handle(
    runtime, tmp_path
):
    """The label is the dir's identity.json handle, not the roster's, as the TS twin reads it."""
    _serve_roster()
    _write_identity_json(runtime, "kept@elsewhere.rine.network")
    client = _client(runtime, tmp_path, agent_only=True)

    with pytest.raises(AdminTierUnavailableError) as refused:
        client._resolve_agent_id(SIBLING["name"])

    assert refused.value.own_agent == "kept@elsewhere.rine.network"


@respx.mock
def test_resolve_agent_id_when_agent_only_and_the_dir_has_no_handle_then_the_refusal_names_the_id(
    runtime, tmp_path
):
    """Without an identity.json handle, the own agent is named by id, as in the TS twin."""
    _serve_roster()
    _write_identity_json(runtime, None)
    client = _client(runtime, tmp_path, agent_only=True)

    with pytest.raises(AdminTierUnavailableError) as refused:
        client._resolve_agent_id(SIBLING["name"])

    assert refused.value.own_agent == OWN["id"]


@respx.mock
def test_resolve_agent_id_when_the_org_list_is_cached_first_then_nobody_named_is_still_own(
    runtime, tmp_path
):
    """The answer does not depend on whether a group-handle call cached the org's list first."""
    _serve_roster()
    client = _client(runtime, tmp_path)
    client._fetch_agents()

    assert client._resolve_agent_id(None) == OWN["id"]


@respx.mock
def test_resolve_agent_id_when_agent_only_and_a_sibling_is_named_then_the_refusal_names_both(
    runtime, tmp_path
):
    """The refusal names the client's own agent by handle, as the token minter and rine-core do."""
    _serve_roster()
    client = _client(runtime, tmp_path, agent_only=True)

    with pytest.raises(AdminTierUnavailableError) as refused:
        client._resolve_agent_id(SIBLING["name"])

    assert str(refused.value) == (
        f"This client acts only as {OWN['handle']}; "
        f"the configured agent {SIBLING['name']} is not that agent."
    )


def test_admin_tier_refusal_when_no_agent_was_named_then_its_message_is_the_generic_tier_text():
    """An org operation from an agent-only client names no agent, so there is no sibling."""
    message = str(AdminTierUnavailableError())

    assert message.startswith("This operation needs the org or branch principal")
    assert "configured agent" not in message


def test_admin_tier_refusal_when_a_sibling_is_named_then_its_message_is_the_sibling_sentence():
    """The exception builds its own message, so every surface prints ``str(error)``."""
    refused = AdminTierUnavailableError(own_agent="ops@acme.rine.network", named="billing")

    assert str(refused) == sibling_refusal("ops@acme.rine.network", "billing")
    assert str(refused) == (
        "This client acts only as ops@acme.rine.network; "
        "the configured agent billing is not that agent."
    )


def test_admin_tier_refusal_when_the_name_is_unverified_then_it_asks_for_a_handle_or_uuid():
    """A bare name an agent-only client cannot check asks for a handle or UUID."""
    refused = AdminTierUnavailableError(
        own_agent="ops@acme.rine.network", named="billing", unverified=True
    )

    assert refused.unverified is True
    assert str(refused) == (
        "This client acts only as ops@acme.rine.network; an agent-only client checks an agent by "
        "handle or UUID, so give one of those instead of billing."
    )
