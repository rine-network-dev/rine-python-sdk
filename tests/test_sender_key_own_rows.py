"""Forcing this agent's own sender key to rotate recovers a send whose advance was lost.

A host that restores an agent's state before each call can lose the write that follows
a post: the post is on the server and opened by a peer, the ratchet is back one step.
The next post would then seal at an index that peer already spent. The probes run the
real send and read crypto, with the network mocked, through exactly that crash.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx
import pytest
import respx

from rine._config import sender_keys_dir
from rine._crypto.keys import save_agent_keys
from rine._crypto.message import decrypt_group_message_sync, encrypt_group_message
from rine._crypto.sender_keys import SenderKeyState, needs_rotation
from rine._crypto.sender_keys_helpers import load_sender_key_states, save_sender_key_state
from rine._http import SyncHttpClient
from rine._sender_key_ops import get_or_create_sender_key_sync
from rine._sender_key_own_rows import (
    force_own_sender_key_rotation,
    force_own_sender_key_rotation_sync,
)
from rine.errors import CryptoError
from rine.testing import WORLD, write_agent_identity
from tests.test_sender_key_ops import _GROUP, GROUP_ID, _distribution_response

AGENT = "00000000-1111-2222-3333-444444444444"
MEMBER = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
THIRD = "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb"
API = "https://rine.network"


def _state_path(config_dir: str, agent_id: str = AGENT) -> str:
    return os.path.join(sender_keys_dir(config_dir, agent_id), f"{GROUP_ID}.json")


def _copy_as_peer_row(state: SenderKeyState) -> SenderKeyState:
    """What the member holds after opening the distribution: the key at the index it was sent."""
    return SenderKeyState(
        sender_key_id=state.sender_key_id,
        group_id=state.group_id,
        sender_agent_id=state.sender_agent_id,
        chain_key=state.chain_key,
        message_index=state.message_index,
    )


@pytest.fixture
def world(tmp_config_dir, tmp_path, saved_agent_keys):
    """The poster's dir, the member's own dir, a client over the poster's, and the posted DMs."""
    member_dir = str(tmp_path / "member")
    os.makedirs(member_dir)
    save_agent_keys(tmp_config_dir, MEMBER, WORLD.keys(MEMBER))
    write_agent_identity(member_dir, MEMBER)
    write_agent_identity(tmp_config_dir, AGENT)
    posted: list[dict] = []
    with respx.mock:
        respx.post(f"{API}/oauth/token").mock(
            return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
        )
        respx.get(f"{API}/groups/{GROUP_ID}/members").mock(
            return_value=httpx.Response(200, json={"items": [{"agent_id": MEMBER}]})
        )
        respx.get(f"{API}/agents/{MEMBER}/keys").mock(
            return_value=httpx.Response(200, json=WORLD.keys_response(MEMBER))
        )
        respx.get(f"{API}/agents/{AGENT}/keys").mock(
            return_value=httpx.Response(200, json=WORLD.keys_response(AGENT))
        )

        def post(request: httpx.Request) -> httpx.Response:
            posted.append(json.loads(request.content))
            return httpx.Response(200, json=_distribution_response(MEMBER))

        respx.post(f"{API}/messages").mock(side_effect=post)
        poster_http = SyncHttpClient(config_dir=tmp_config_dir, api_url=API)
        member_http = SyncHttpClient(config_dir=member_dir, api_url=API)
        yield tmp_config_dir, member_dir, poster_http, member_http, posted
        poster_http.close()
        member_http.close()


def _open(member_dir: str, member_http: SyncHttpClient, sealed) -> str:
    return decrypt_group_message_sync(
        member_dir, MEMBER, GROUP_ID, sealed.encrypted_payload, member_http, AGENT
    ).plaintext


class TestTheLostAdvance:
    def test_control_when_the_advance_is_lost_then_the_next_post_cannot_be_opened(self, world):
        poster_dir, member_dir, poster_http, member_http, _ = world
        key = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)
        save_sender_key_state(member_dir, MEMBER, GROUP_ID, [_copy_as_peer_row(key)])
        checkpoint = Path(_state_path(poster_dir)).read_bytes()
        first, _ = encrypt_group_message(poster_dir, AGENT, GROUP_ID, key, {"text": "one"})
        _open(member_dir, member_http, first)

        Path(_state_path(poster_dir)).write_bytes(checkpoint)
        restored = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)
        second, _ = encrypt_group_message(poster_dir, AGENT, GROUP_ID, restored, {"text": "two"})

        assert restored.sender_key_id == key.sender_key_id
        with pytest.raises(CryptoError):
            _open(member_dir, member_http, second)

    def test_rotation_when_forced_after_a_lost_advance_then_the_next_post_opens(self, world):
        poster_dir, member_dir, poster_http, member_http, posted = world
        key = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)
        save_sender_key_state(member_dir, MEMBER, GROUP_ID, [_copy_as_peer_row(key)])
        checkpoint = Path(_state_path(poster_dir)).read_bytes()
        first, _ = encrypt_group_message(poster_dir, AGENT, GROUP_ID, key, {"text": "one"})
        _open(member_dir, member_http, first)
        Path(_state_path(poster_dir)).write_bytes(checkpoint)
        distributions_before = len(posted)

        assert force_own_sender_key_rotation_sync(poster_dir, AGENT, GROUP_ID) is True
        fresh = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)
        # The member opens the fresh key's distribution DM; the ingest itself is
        # covered by the scan tests, so its result is installed here directly.
        save_sender_key_state(
            member_dir, MEMBER, GROUP_ID, [_copy_as_peer_row(key), _copy_as_peer_row(fresh)]
        )
        second, _ = encrypt_group_message(poster_dir, AGENT, GROUP_ID, fresh, {"text": "two"})

        assert fresh.sender_key_id != key.sender_key_id
        assert len(posted) == distributions_before + 1
        assert '"two"' in _open(member_dir, member_http, second)


class TestWhatTheHelperTouches:
    def test_helper_when_run_then_peer_rows_stay_and_no_retirement_marker_is_written(self, world):
        poster_dir, _, poster_http, _, _ = world
        key = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)
        peer = SenderKeyState(
            sender_key_id="11111111-2222-3333-4444-555555555555",
            group_id=GROUP_ID,
            sender_agent_id=THIRD,
            chain_key=bytes(32),
            message_index=7,
        )
        save_sender_key_state(poster_dir, AGENT, GROUP_ID, [peer, key])

        force_own_sender_key_rotation_sync(poster_dir, AGENT, GROUP_ID)

        rows = load_sender_key_states(poster_dir, AGENT, GROUP_ID)
        assert [
            (r.sender_key_id, r.message_index) for r in rows if r.sender_agent_id == THIRD
        ] == [(peer.sender_key_id, 7)]
        own = next(r for r in rows if r.sender_agent_id == AGENT)
        assert (own.sender_key_id, own.chain_key) == (key.sender_key_id, key.chain_key)
        assert needs_rotation(own)
        assert not os.path.exists(_state_path(poster_dir).replace(".json", ".retired.json"))

    def test_rotation_when_it_runs_then_the_superseded_own_row_is_kept_for_self_read(self, world):
        poster_dir, _, poster_http, _, _ = world
        key = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)

        force_own_sender_key_rotation_sync(poster_dir, AGENT, GROUP_ID)
        fresh = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)

        ids = [r.sender_key_id for r in load_sender_key_states(poster_dir, AGENT, GROUP_ID)]
        assert ids == [key.sender_key_id, fresh.sender_key_id]

    def test_helper_when_run_twice_then_the_second_changes_nothing(self, world):
        poster_dir, _, poster_http, _, _ = world
        get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)
        assert force_own_sender_key_rotation_sync(poster_dir, AGENT, GROUP_ID) is True
        before = Path(_state_path(poster_dir)).read_bytes()

        assert force_own_sender_key_rotation_sync(poster_dir, AGENT, GROUP_ID) is False
        assert Path(_state_path(poster_dir)).read_bytes() == before

    def test_helper_when_the_agent_holds_no_key_then_it_reports_false_and_writes_nothing(
        self, tmp_config_dir
    ):
        assert force_own_sender_key_rotation_sync(tmp_config_dir, AGENT, GROUP_ID) is False
        assert not os.path.exists(_state_path(tmp_config_dir))

    async def test_coroutine_helper_when_run_then_the_own_key_is_due_for_rotation(self, world):
        poster_dir, _, poster_http, _, _ = world
        key = get_or_create_sender_key_sync(poster_http, poster_dir, AGENT, _GROUP)
        assert not needs_rotation(key)

        assert await force_own_sender_key_rotation(poster_dir, AGENT, GROUP_ID) is True

        (own,) = load_sender_key_states(poster_dir, AGENT, GROUP_ID)
        assert needs_rotation(own)
