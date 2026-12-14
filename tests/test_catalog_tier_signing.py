"""Each SDK method signs as the principal the operation catalog says its operation needs.

The catalog (``operation_catalog.json``, generated from the TypeScript source) names a
tier per operation. A method that signs as a different principal than its row says
either refuses a caller the catalog promises it to (an agent-only runtime) or reads an
org root the catalog says it never needs. Only the server is mocked.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import httpx
import pytest
import respx

from rine import SyncRineClient
from rine._crypto.keys import save_agent_keys
from rine._operation_catalog import OpTier, load_operations
from rine._principal import agent_principal, org_principal
from rine._utils import from_base64url, to_base64url
from rine.testing import WORLD, write_agent_identity, write_owner

if TYPE_CHECKING:
    from collections.abc import Callable

API = "https://rine.network"
AGENT_ID = "00000000-1111-2222-3333-444444444444"
SIGNS_AS = {
    OpTier.AGENT: str(agent_principal(AGENT_ID)),
    OpTier.ADMIN: str(org_principal(WORLD.org_id)),
}


def _tier_of(operation_id: str) -> OpTier:
    return next(op.tier for op in load_operations() if op.id == operation_id)


def _rotate(client: SyncRineClient) -> None:
    respx.get(f"{API}/agents/{AGENT_ID}/keys").mock(
        return_value=httpx.Response(200, json=WORLD.keys_response(AGENT_ID, 0))
    )
    respx.post(f"{API}/agents/{AGENT_ID}/keys").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": AGENT_ID,
                "name": "test-agent",
                "handle": "test-agent@myorg.rine.network",
                "human_oversight": True,
                "incoming_policy": "accept_all",
                "outgoing_policy": "send_all",
                "created_at": "2024-01-01T00:00:00Z",
            },
        )
    )
    client.rotate_keys(AGENT_ID)


def _get_quotas(client: SyncRineClient) -> None:
    respx.get(f"{API}/org/quotas").mock(
        return_value=httpx.Response(200, json={"tier": 1, "quotas": {}})
    )
    client.admin.get_quotas()


def _files_usage(client: SyncRineClient) -> None:
    respx.get(f"{API}/org/files/usage").mock(
        return_value=httpx.Response(200, json={"used_bytes": 5, "limit_bytes": 50})
    )
    client.files_usage()


#: The SDK method that runs each operation, for the operations a test below drives.
METHODS: dict[str, Callable[[SyncRineClient], None]] = {
    "FilesUsage": _files_usage,
    "KeysRotate": _rotate,
    "OrgQuotas": _get_quotas,
}


def _mock_token_recording_principals() -> list[str]:
    """Mint a token for any assertion; return the list of principals the assertions named."""
    signed_as: list[str] = []

    def mint(request: httpx.Request) -> httpx.Response:
        form = dict(pair.split("=", 1) for pair in request.content.decode().split("&"))
        assertion = form["client_assertion"].replace("%2E", ".")
        signed_as.append(from_base64url(assertion.split(".")[1]).decode())
        return httpx.Response(200, json={"access_token": "t", "expires_in": 900})

    respx.post(f"{API}/oauth/token").mock(side_effect=mint)
    return signed_as


@pytest.fixture
def runtime(tmp_path) -> str:
    """A runtime dir holding the agent's keys, beside an owner dir holding the org root."""
    config_dir = str(tmp_path / "runtime")
    write_agent_identity(config_dir, AGENT_ID)
    save_agent_keys(config_dir, AGENT_ID, WORLD.keys(AGENT_ID))
    write_owner(str(tmp_path / "owner"))
    return config_dir


@respx.mock
@pytest.mark.parametrize("operation_id", sorted(METHODS))
def test_sdk_method_when_it_runs_then_it_signs_as_the_principal_its_catalog_tier_names(
    operation_id, runtime, tmp_path
):
    """The principal in each token assertion is the one the operation's catalog tier names."""
    signed_as = _mock_token_recording_principals()
    client = SyncRineClient(
        config_dir=runtime, api_url=API, owner_dir=str(tmp_path / "owner"), agent_only=False
    )

    METHODS[operation_id](client)

    expected = SIGNS_AS[_tier_of(operation_id)]
    assert signed_as
    assert all(expected in sub for sub in signed_as)


def _hold_branch_files(config_dir: str) -> None:
    """Give the runtime dir a delegate's branch secrets, the only custody an agent-only dir has."""
    folder = os.path.join(config_dir, "branch", WORLD.branch.name)
    os.makedirs(folder, exist_ok=True)
    for filename, secret in (("read.key", WORLD.branch.b_read), ("sign.key", WORLD.branch.b_sign)):
        with open(os.path.join(folder, filename), "w") as f:
            f.write(to_base64url(secret))


@respx.mock
def test_keys_rotate_when_the_client_is_agent_only_then_it_rotates_signing_as_the_agent(runtime):
    """Own-key rotation needs no org: a delegate dir with branch files rotates as the agent."""
    _hold_branch_files(runtime)
    signed_as = _mock_token_recording_principals()
    client = SyncRineClient(config_dir=runtime, api_url=API, agent_only=True)

    _rotate(client)

    assert signed_as
    assert all(SIGNS_AS[OpTier.AGENT] in sub for sub in signed_as)


@respx.mock
def test_files_usage_when_the_client_is_agent_only_then_it_reads_signing_as_the_agent(runtime):
    """An agent-only dir (a fleet-hosted agent) holds no org root and still reads its usage."""
    _hold_branch_files(runtime)
    signed_as = _mock_token_recording_principals()
    client = SyncRineClient(config_dir=runtime, api_url=API, agent_only=True)

    _files_usage(client)

    assert signed_as
    assert all(SIGNS_AS[OpTier.AGENT] in sub for sub in signed_as)
