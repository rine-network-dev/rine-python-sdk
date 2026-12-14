"""A payload at the inline budget seals under the server's limit in every mode.

``tests/vectors/files/manifest.json`` (``inline_ceiling``) gives the sizes the TypeScript stack
reaches for the same payload; the real sealers here must land on the same lengths.
"""

from __future__ import annotations

import hashlib

import pytest
import respx

from rine._crypto.keys import make_kid, save_agent_keys
from rine._crypto.message import encrypt_message
from rine._crypto.sender_keys import generate_sender_key, seal_group
from rine._files.entries import INLINE_PAYLOAD_MAX
from rine._files.payload import ensure_inline_budget, fallback_line, serialized_size
from rine._mls import encrypt_mls_group_message
from rine._utils import compact_json, from_base64url, to_base64url
from rine.testing import WORLD
from tests.files_vectors_support import load_vector
from tests.test_mls_messages import GROUP, Peer, _join_group, _mock_no_handshakes

CEILING = load_vector("manifest.json")["inline_ceiling"]
RECIPE = CEILING["recipe"]
LIMIT = CEILING["encrypted_payload_limit_b64u"]
SENDER_ID = CEILING["sender"]["agent_id"]
RECIPIENT_ID = CEILING["recipient_agent_id"]
GROUP_ID = CEILING["group_id"]
NON_ASCII = "é"


def _entry(name: str, text: str) -> dict:
    raw = text.encode()
    return {
        "kind": "inline",
        "name": name,
        "media_type": RECIPE["media_type"],
        "size": len(raw),
        "sha256_plain": to_base64url(hashlib.sha256(raw).digest()),
        "text": text,
    }


def _ceiling_payload(filler: str) -> dict:
    """The recipe's payload with ``filler`` standing in for its ASCII filler, byte for byte."""
    entries = []
    for spec in RECIPE["entries"]:
        if filler == RECIPE["filler_char"]:
            text = filler * spec["filler_len"]
        else:
            width = len(filler.encode())
            text = filler * (spec["filler_len"] // width) + "x" * (spec["filler_len"] % width)
        entries.append(_entry(spec["name"], text))
    return {"text": fallback_line(entries), "attachments": entries}


@pytest.fixture(params=[RECIPE["filler_char"], NON_ASCII], ids=["ascii", "non-ascii"])
def payload(request) -> dict:
    return _ceiling_payload(request.param)


def test_the_ceiling_payload_is_exactly_the_inline_budget_in_either_script(payload):
    assert serialized_size(payload) == CEILING["payload_len"] == INLINE_PAYLOAD_MAX
    ensure_inline_budget(payload)


def test_a_non_ascii_ceiling_payload_is_made_of_multibyte_text():
    payload = _ceiling_payload(NON_ASCII)

    assert len(payload["attachments"][0]["text"]) < payload["attachments"][0]["size"]


def test_the_ascii_ceiling_payload_is_the_vectors():
    compact = compact_json(_ceiling_payload(RECIPE["filler_char"]))

    assert hashlib.sha256(compact).hexdigest() == CEILING["payload_sha256"]


def test_the_budget_counts_the_bytes_this_stack_seals_with_no_normalisation_of_numbers():
    payload = {"values": [1.0, 2.5, 1e21]}

    sealed_bytes = compact_json(payload)

    assert sealed_bytes == b'{"values":[1.0,2.5,1e+21]}'
    assert serialized_size(payload) == len(sealed_bytes)


def test_a_one_to_one_seal_lands_on_the_vectors_lengths_and_under_the_limit(
    tmp_config_dir, payload
):
    save_agent_keys(tmp_config_dir, SENDER_ID, WORLD.keys(SENDER_ID))

    sealed = encrypt_message(tmp_config_dir, SENDER_ID, WORLD.verified(RECIPIENT_ID), payload)

    hybrid = CEILING["hpke_hybrid_v2"]
    assert len(sealed.encrypted_payload) == hybrid["recipient_copy"]["b64u_len"] < LIMIT
    assert sealed.self_encrypted_payload is not None
    assert len(sealed.self_encrypted_payload) == hybrid["self_copy"]["b64u_len"] < LIMIT


def test_a_sender_key_seal_lands_on_the_vectors_length_and_under_the_limit(payload):
    keys = WORLD.keys(SENDER_ID)
    state = generate_sender_key(GROUP_ID, SENDER_ID)
    state.message_index = CEILING["sender_key_v1"]["message_index"]

    wire, _ = seal_group(
        keys.signing.private_key, make_kid(SENDER_ID, 0), state, compact_json(payload)
    )

    expected = CEILING["sender_key_v1"]
    assert len(wire) == expected["wire_len"]
    assert len(to_base64url(wire)) == expected["b64u_len"] < LIMIT


@respx.mock
@pytest.mark.usefixtures("mls_escrow_stub")
def test_an_mls_seal_stays_within_the_vectors_wire_ceiling_and_under_the_limit(
    sync_client, tmp_config_dir, agent_id, other_agent_id, tmp_path, payload
):
    peer = Peer(tmp_path, other_agent_id, agent_id)
    _join_group(sync_client, tmp_config_dir, agent_id, peer)
    _mock_no_handshakes()

    sent = encrypt_mls_group_message(sync_client._http, tmp_config_dir, agent_id, GROUP, payload)

    wire = from_base64url(sent.encrypted_payload)
    assert len(wire) <= CEILING["mls_v1"]["max_wire_bytes"]
    assert len(sent.encrypted_payload) <= LIMIT
