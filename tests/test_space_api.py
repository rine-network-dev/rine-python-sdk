"""The typed space routes: paths, headers, request bodies and the errors the codes map to."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from rine._spaces.api import MAX_ENVELOPES_PER_POST, SpaceApi
from rine._spaces.server_errors import (
    RotationRequiredError,
    SpaceNotFoundError,
    StaleEpochError,
    VersionConflictError,
)
from rine._spaces.wire_requests import EnvelopeUpload, EpochClaim, WriteVersion
from rine._utils import to_base64url

API = "https://rine.network"
SPACE = f"{API}/groups/g-1/space"
ACTING = {"X-Rine-Agent": "agent-1"}


@pytest.fixture
def space(sync_client) -> SpaceApi:
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    return SpaceApi(sync_client._http, "g-1", headers=ACTING)


def _envelope(n: int = 0) -> EnvelopeUpload:
    return EnvelopeUpload(1, "rine:e#0", b"sealed", b"sig", "rine:s#0", recipient_agent_id=f"r{n}")


def _write() -> WriteVersion:
    return WriteVersion(b"meta", 1, b"sig", "rine:s#0", {"type": "post"})


@respx.mock
def test_keys_when_served_parses_bytes_and_sends_the_acting_agent_headers(space):
    route = respx.get(f"{SPACE}/keys").mock(
        return_value=httpx.Response(
            200,
            json={
                "epochs": [
                    {
                        "epoch": 0,
                        "key_commitment": to_base64url(b"c" * 32),
                        "rotator_kid": "rine:r#0",
                        "signature": to_base64url(b"s" * 64),
                    }
                ],
                "path_key_commitment": None,
                "my_envelopes": [],
                "pending": [{"agent_id": "a", "have_epoch": None, "floor": 0}],
                "rotation_due": True,
            },
        )
    )

    keys = space.keys()

    assert keys.newest.key_commitment == b"c" * 32
    assert keys.pending[0].floor == 0
    assert keys.rotation_due
    assert route.calls[0].request.headers["X-Rine-Agent"] == "agent-1"


@respx.mock
def test_keys_when_a_byte_field_is_not_canonical_base64url_is_refused(space):
    respx.get(f"{SPACE}/keys").mock(
        return_value=httpx.Response(
            200,
            json={
                "epochs": [
                    {
                        "epoch": 0,
                        "key_commitment": "AA==",
                        "rotator_kid": "k",
                        "signature": "AA",
                    }
                ],
                "path_key_commitment": None,
                "my_envelopes": [],
                "pending": [],
                "rotation_due": False,
            },
        )
    )

    with pytest.raises(ValueError, match="canonical"):
        space.keys()


@respx.mock
def test_post_envelopes_sends_each_envelope_in_its_wire_form(space):
    route = respx.post(f"{SPACE}/keys/envelopes").mock(return_value=httpx.Response(204))

    space.post_envelopes([_envelope(1)])

    body = json.loads(route.calls[0].request.content)
    assert body == {
        "envelopes": [
            {
                "max_epoch": 1,
                "recipient_enc_kid": "rine:e#0",
                "sealed": to_base64url(b"sealed"),
                "signature": to_base64url(b"sig"),
                "kid": "rine:s#0",
                "recipient_agent_id": "r1",
            }
        ]
    }


@pytest.mark.parametrize("count", [0, MAX_ENVELOPES_PER_POST + 1])
def test_post_envelopes_when_the_batch_size_is_out_of_range_is_refused_before_any_request(
    space, count
):
    with pytest.raises(ValueError, match="envelope"):
        space.post_envelopes([_envelope(n) for n in range(count)])


@respx.mock
@pytest.mark.parametrize(
    ("kwargs", "header", "value"),
    [({"if_match": 3}, "if-match", '"3"'), ({"if_none_match": True}, "if-none-match", "*")],
)
def test_put_sends_the_precondition_it_was_given(space, kwargs, header, value):
    route = respx.put(f"{SPACE}/entries/tag").mock(
        return_value=httpx.Response(409, json={"error": "version_conflict"})
    )

    with pytest.raises(VersionConflictError):
        space.put("tag", _write(), **kwargs)

    assert route.calls[0].request.headers[header] == value


@pytest.mark.parametrize("kwargs", [{}, {"if_match": 1, "if_none_match": True}])
def test_put_when_the_preconditions_are_not_exactly_one_is_refused(space, kwargs):
    with pytest.raises(ValueError, match="exactly one"):
        space.put("tag", _write(), **kwargs)


@respx.mock
def test_post_epoch_when_another_member_rotated_first_raises_stale_epoch_with_the_epoch(space):
    respx.post(f"{SPACE}/epochs").mock(
        return_value=httpx.Response(409, json={"error": "stale_epoch", "current_epoch": 4})
    )

    with pytest.raises(StaleEpochError) as stale:
        space.post_epoch(5, EpochClaim(b"c" * 32, b"s" * 64, "rine:s#0"), _envelope())

    assert stale.value.current_epoch == 4


@respx.mock
def test_get_when_a_write_needs_a_rotation_first_raises_rotation_required_with_the_epoch(space):
    respx.get(SPACE).mock(
        return_value=httpx.Response(409, json={"error": "rotation_required", "current_epoch": 2})
    )

    with pytest.raises(RotationRequiredError) as due:
        space.get()

    assert due.value.current_epoch == 2


@respx.mock
def test_put_when_the_entry_moved_on_raises_version_conflict_with_the_newest(space):
    body = {"error": "version_conflict", "current_n": 7, "current_version_hash": "abc"}
    respx.put(f"{SPACE}/entries/tag").mock(return_value=httpx.Response(409, json=body))

    with pytest.raises(VersionConflictError) as moved:
        space.put("tag", _write(), if_match=6)

    assert (moved.value.current_n, moved.value.current_version_hash) == (7, "abc")


@respx.mock
def test_get_when_the_group_has_no_space_raises_space_not_found(space):
    respx.get(SPACE).mock(return_value=httpx.Response(404, json={"error": "space_not_found"}))

    with pytest.raises(SpaceNotFoundError):
        space.get()
