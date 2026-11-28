"""Per-operation signing across a key rotation and for a sibling named only in the path."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from rine._crypto.keys import save_agent_keys
from rine._http import SyncHttpClient
from rine._principal import agent_principal, org_principal
from rine._route_tier import request_scope
from rine._utils import from_base64url, to_base64url
from rine.errors import AuthenticationError
from rine.testing import WORLD, write_agent_identity, write_owner

API = "https://rine.network"
AGENT_ID = "00000000-1111-2222-3333-444444444444"
SIBLING_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PEER_ID = "99999999-8888-7777-6666-555555555555"


class _RotatingServer:
    """Mints a token only for an assertion signed by the agent's current key generation.

    Raising ``gen`` is a rotation: every token minted before it is refused with a 401.
    """

    def __init__(self) -> None:
        self.gen = 0
        self.seen: list[str] = []

    def _signed_by_current_key(self, assertion: str) -> bool:
        head, body, sig = assertion.split(".")
        public = WORLD.keys(AGENT_ID, self.gen).signing.public_key
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(
                from_base64url(sig), f"{head}.{body}".encode()
            )
        except InvalidSignature:
            return False
        return True

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/token":
            form = dict(pair.split("=", 1) for pair in request.content.decode().split("&"))
            assertion = form["client_assertion"].replace("%2E", ".")
            sub = from_base64url(assertion.split(".")[1]).decode()
            if str(agent_principal(AGENT_ID)) in sub and not self._signed_by_current_key(
                assertion
            ):
                return httpx.Response(401, json={"detail": "Invalid client assertion"})
            token = to_base64url(f"{self.gen}|{sub}".encode())
            return httpx.Response(200, json={"access_token": token, "expires_in": 900})
        gen, sub = from_base64url(request.headers["Authorization"][7:]).decode().split("|", 1)
        if str(agent_principal(AGENT_ID)) in sub and int(gen) != self.gen:
            return httpx.Response(401, json={"detail": "token predates a rotation"})
        self.seen.append(next(p for p in _PRINCIPALS if p in sub))
        return httpx.Response(200, json={"ok": True})


_PRINCIPALS = (str(agent_principal(AGENT_ID)), str(org_principal(WORLD.org_id)))


@pytest.fixture
def server() -> _RotatingServer:
    """A fresh fake server at key generation 0."""
    return _RotatingServer()


@pytest.fixture
def client(server, tmp_path) -> SyncHttpClient:
    """A runtime dir holding the agent and its sibling, beside an owner dir with the root."""
    runtime, owner = str(tmp_path / "runtime"), str(tmp_path / "owner")
    write_agent_identity(runtime, AGENT_ID)
    save_agent_keys(runtime, SIBLING_ID, WORLD.keys(SIBLING_ID))
    write_owner(owner)
    return SyncHttpClient(
        config_dir=runtime,
        api_url=API,
        http_client=httpx.Client(transport=httpx.MockTransport(server.handle)),
        owner_dir=owner,
    )


def test_request_when_the_agent_key_rotated_then_the_refresh_signs_with_the_new_key(
    server, client, tmp_path
):
    """The agent's key rotated on disk: the 401 refresh re-reads it and the request lands."""
    client.get(f"/agents/{AGENT_ID}/messages")
    save_agent_keys(str(tmp_path / "runtime"), AGENT_ID, WORLD.keys(AGENT_ID, 1))
    server.gen = 1

    assert client.get(f"/agents/{AGENT_ID}/messages") == {"ok": True}
    assert server.seen == [str(agent_principal(AGENT_ID))] * 2


def test_request_when_the_key_rotated_and_the_disk_is_unchanged_then_the_refusal_surfaces(
    server, client
):
    """The server moved on but no new key was saved: the refusal reaches the caller."""
    client.get(f"/agents/{AGENT_ID}/messages")
    server.gen = 1

    with pytest.raises(AuthenticationError):
        client.get(f"/agents/{AGENT_ID}/messages")


def test_request_when_the_path_names_a_held_sibling_then_the_admin_tier_signs(server, client):
    """A sibling named only in the path (an SDK-internal call): the org signs, as for a header."""
    client.get(f"/agents/{SIBLING_ID}/mls/welcomes")

    assert server.seen == [str(org_principal(WORLD.org_id))]


def test_request_when_the_path_looks_up_a_held_siblings_keys_then_the_agent_signs(server, client):
    """A key lookup acts as nobody, so a sibling whose keys sit in this dir needs no org."""
    client.get(f"/agents/{SIBLING_ID}/keys")

    assert server.seen == [str(agent_principal(AGENT_ID))]


def test_request_when_the_path_names_a_peer_then_the_agent_signs(server, client):
    """A path naming an agent this dir holds no keys for (a peer lookup): the agent signs."""
    client.get(f"/agents/{PEER_ID}/keys")

    assert server.seen == [str(agent_principal(AGENT_ID))]


@pytest.mark.parametrize(
    "actor", ["Bot@Acme.Rine.Network", "bot@acme", AGENT_ID.upper()], ids=["handle", "short", "id"]
)
def test_request_when_the_actor_is_the_dirs_own_agent_by_another_spelling_then_the_agent_signs(
    server, client, tmp_path, actor
):
    """The agent's own handle (either form, any case) or upper-case id is still the agent."""
    (tmp_path / "runtime" / "identity.json").write_text(
        json.dumps(
            {
                "home": str(tmp_path / "runtime"),
                "created_at": "2026-11-20T00:00:00Z",
                "handle": "bot@acme.rine.network",
            }
        )
    )

    client.get("/groups", extra_headers={"X-Rine-Agent": actor})

    assert server.seen == [str(agent_principal(AGENT_ID))]


def test_request_when_the_actor_is_a_handle_the_dir_does_not_hold_then_the_org_signs(
    server, client, tmp_path
):
    """A handle that is not the dir's own agent goes to the admin tier."""
    (tmp_path / "runtime" / "identity.json").write_text(
        json.dumps(
            {
                "home": str(tmp_path / "runtime"),
                "created_at": "2026-11-20T00:00:00Z",
                "handle": "bot@acme.rine.network",
            }
        )
    )

    client.get("/groups", extra_headers={"X-Rine-Agent": "other@acme.rine.network"})

    assert server.seen == [str(org_principal(WORLD.org_id))]


_VECTORS = json.loads(
    (Path(__file__).parents[2] / "rine-core/test/fixtures/route-scope-vectors.json").read_text()
)["vectors"]


@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
def test_request_scope_when_given_a_shared_vector_then_it_matches_the_ts_twin(vector):
    """Every scope vector rine-core's tests pin comes out the same here."""
    scope = request_scope(vector["method"], vector["path"], vector["headers"])

    assert scope.tier.value == vector["tier"]
    assert scope.actor == vector["actor"]
    assert scope.path_agent == vector["pathAgent"]
