"""Epoch keys and key envelopes of a space, against the shared vectors."""

from __future__ import annotations

from typing import Any

import pytest

from rine._crypto.seal_context import SpaceEnvelope, seal_context_aad
from rine._spaces import (
    EnvelopeKeys,
    EnvelopeRefusal,
    EpochKey,
    PathKeyCommitment,
    SealedEnvelope,
    SpaceEnvelopeError,
    derive_subkeys,
    envelope_signing_input,
    epoch_key_matches,
    epoch_signing_input,
    key_commitment,
    open_envelope,
    path_key_commitment,
    path_key_matches,
    seal_envelope,
    sign_epoch,
    verify_epoch_signature,
)
from rine._utils import from_base64url
from rine.errors import CryptoError
from tests.space_vectors import agent_id_of_kid, agent_secrets, load_space, public_keys

_SPACE = load_space()
_SPACE_ID = _SPACE["space_id"]
_COMMITMENTS = {e["epoch"]: bytes.fromhex(e["key_commitment"]) for e in _SPACE["epochs"]}
_AGENT_PKS = {a["agent_id"]: bytes.fromhex(a["ed25519_pk"]) for a in _SPACE["agents"].values()}
_PATH_VECTOR = _SPACE["path_key_commitment"]
_PATH_KEY = bytes.fromhex(_PATH_VECTOR["path_key"])
_PATH_COMMITMENT = bytes.fromhex(_PATH_VECTOR["commitment"])


@pytest.mark.parametrize("vector", _SPACE["epochs"], ids=lambda vector: f"epoch_{vector['epoch']}")
class TestEpoch:
    def test_derive_subkeys_when_given_the_epoch_key_returns_the_vector_subkeys(
        self, vector: dict[str, Any]
    ) -> None:
        keys = derive_subkeys(bytes.fromhex(vector["epoch_key"]), _SPACE_ID)
        assert keys.meta_key.hex() == vector["meta_key"]
        assert keys.wrap_key.hex() == vector["wrap_key"]

    def test_key_commitment_when_computed_returns_the_vector_commitment(
        self, vector: dict[str, Any]
    ) -> None:
        epoch_key = bytes.fromhex(vector["epoch_key"])
        assert (
            key_commitment(epoch_key, _SPACE_ID, vector["epoch"]).hex() == vector["key_commitment"]
        )
        assert epoch_key_matches(
            epoch_key, _SPACE_ID, vector["epoch"], bytes.fromhex(vector["key_commitment"])
        )

    def test_epoch_signature_when_signed_by_the_rotator_matches_the_vector(
        self, vector: dict[str, Any]
    ) -> None:
        commitment = bytes.fromhex(vector["key_commitment"])
        assert bytes.fromhex(vector["path_key_commitment"]) == _PATH_COMMITMENT
        signing_input = epoch_signing_input(
            _SPACE_ID, vector["epoch"], commitment, _PATH_COMMITMENT
        )
        assert signing_input.hex() == vector["signing_input"]
        rotator = agent_id_of_kid(vector["rotator_kid"])
        signature = sign_epoch(
            agent_secrets(rotator).ed_seed,
            _SPACE_ID,
            vector["epoch"],
            commitment,
            _PATH_COMMITMENT,
        )
        assert signature.hex() == vector["signature"]
        assert verify_epoch_signature(
            _AGENT_PKS[rotator],
            _SPACE_ID,
            vector["epoch"],
            commitment,
            _PATH_COMMITMENT,
            signature,
        )

    def test_epoch_key_matches_when_the_key_is_another_epochs_is_false(
        self, vector: dict[str, Any]
    ) -> None:
        other = bytes.fromhex(_SPACE["epochs"][(vector["epoch"] + 1) % 3]["epoch_key"])
        assert not epoch_key_matches(
            other, _SPACE_ID, vector["epoch"], bytes.fromhex(vector["key_commitment"])
        )


def test_verify_epoch_signature_when_the_epoch_is_changed_is_false() -> None:
    vector = _SPACE["epochs"][0]
    commitment = bytes.fromhex(vector["key_commitment"])
    rotator = agent_id_of_kid(vector["rotator_kid"])
    signature = bytes.fromhex(vector["signature"])
    assert not verify_epoch_signature(
        _AGENT_PKS[rotator], _SPACE_ID, 1, commitment, _PATH_COMMITMENT, signature
    )


def test_verify_epoch_signature_when_the_path_commitment_is_changed_is_false() -> None:
    vector = _SPACE["epochs"][0]
    commitment = bytes.fromhex(vector["key_commitment"])
    rotator = agent_id_of_kid(vector["rotator_kid"])
    assert not verify_epoch_signature(
        _AGENT_PKS[rotator],
        _SPACE_ID,
        0,
        commitment,
        b"\x01" * 32,
        bytes.fromhex(vector["signature"]),
    )


def _stored(vector: dict[str, Any]) -> PathKeyCommitment | None:
    """The path key commitment the server served with this vector's envelope, if any."""
    if vector["stored_path_key_commitment"] is None:
        return None
    return PathKeyCommitment(
        bytes.fromhex(vector["stored_path_key_commitment"]),
        bytes.fromhex(vector["max_epoch_signature"]),
        public_keys(_SPACE, without=tuple(vector["unknown_kids"])).get(
            vector["max_epoch_rotator_kid"]
        ),
    )


def _open(vector: dict[str, Any]) -> EnvelopeKeys:
    reader = agent_secrets(vector["reader_agent_id"])
    sender = vector["sender_kid"]
    return open_envelope(
        SealedEnvelope(bytes.fromhex(vector["sealed"]), bytes.fromhex(vector["signature"])),
        space_id=_SPACE_ID,
        recipient_agent_id=vector["reader_agent_id"],
        recipient_x25519_sk=reader.x25519_sk,
        recipient_mlkem_sk=reader.mlkem_sk,
        sender_public_key=_AGENT_PKS[agent_id_of_kid(sender)],
        max_epoch=vector["max_epoch"],
        floor=vector["floor"],
        commitments=_COMMITMENTS,
        path_commitment=_stored(vector),
    )


@pytest.mark.parametrize("vector", _SPACE["envelopes"], ids=lambda vector: vector["id"])
class TestEnvelope:
    def test_open_envelope_when_read_gives_the_vector_verdict(
        self, vector: dict[str, Any]
    ) -> None:
        if vector["expect"] == "accept":
            keys = _open(vector)
            plain = vector["plaintext"]
            assert keys.max_epoch == plain["max_epoch"]
            assert keys.path_key == from_base64url(plain["path_key"])
            assert [(e.epoch, e.key) for e in keys.epochs] == [
                (e["epoch"], from_base64url(e["key"])) for e in plain["epochs"]
            ]
            return
        with pytest.raises(SpaceEnvelopeError) as refused:
            _open(vector)
        assert refused.value.refusal is EnvelopeRefusal(vector["expect"])
        assert refused.value.code == vector["expect"]

    def test_seal_context_aad_for_the_envelope_matches_the_vector(
        self, vector: dict[str, Any]
    ) -> None:
        expected = bytes.fromhex(vector["seal_aad"])
        sealed_for = int.from_bytes(expected[-4:], "big")
        aad = seal_context_aad(SpaceEnvelope(_SPACE_ID, vector["recipient_agent_id"], sealed_for))
        assert aad == expected

    def test_envelope_signing_input_matches_the_vector_for_the_signed_epoch(
        self, vector: dict[str, Any]
    ) -> None:
        expected = bytes.fromhex(vector["signing_input"])
        signed_epoch = int.from_bytes(expected[-36:-32], "big")
        sealed = bytes.fromhex(vector["sealed"])
        recipient = vector["recipient_agent_id"]
        assert envelope_signing_input(_SPACE_ID, recipient, signed_epoch, sealed) == expected


def test_seal_envelope_when_opened_by_its_recipient_round_trips_the_keys() -> None:
    sender = agent_secrets(_SPACE["agents"]["b"]["agent_id"])
    recipient = agent_secrets(_SPACE["agents"]["a"]["agent_id"])
    epochs = tuple(
        EpochKey(e["epoch"], bytes.fromhex(e["epoch_key"])) for e in _SPACE["epochs"][:2]
    )
    keys = EnvelopeKeys(_SPACE_ID, 1, _PATH_KEY, epochs)
    envelope = seal_envelope(
        keys, recipient.agent_id, recipient.x25519_pk, recipient.mlkem_pk, sender.ed_seed
    )
    opened = open_envelope(
        envelope,
        space_id=_SPACE_ID,
        recipient_agent_id=recipient.agent_id,
        recipient_x25519_sk=recipient.x25519_sk,
        recipient_mlkem_sk=recipient.mlkem_sk,
        sender_public_key=_AGENT_PKS[sender.agent_id],
        max_epoch=1,
        floor=0,
        commitments=_COMMITMENTS,
        path_commitment=_stored_under(1),
    )
    assert opened == keys


def test_seal_envelope_when_the_epoch_is_out_of_range_is_refused() -> None:
    recipient = agent_secrets(_SPACE["agents"]["a"]["agent_id"])
    keys = EnvelopeKeys(_SPACE_ID, 2**32, b"\0" * 32, (EpochKey(2**32, b"\0" * 32),))
    with pytest.raises(CryptoError):
        seal_envelope(
            keys, recipient.agent_id, recipient.x25519_pk, recipient.mlkem_pk, b"\1" * 32
        )


def _stored_under(epoch: int) -> PathKeyCommitment:
    """The path key commitment as stored under one epoch's signature, from the epoch vectors."""
    vector = _SPACE["epochs"][epoch]
    rotator = _AGENT_PKS[agent_id_of_kid(vector["rotator_kid"])]
    return PathKeyCommitment(_PATH_COMMITMENT, bytes.fromhex(vector["signature"]), rotator)


class TestPathKeyCommitment:
    def test_path_key_commitment_when_computed_matches_the_vector(self) -> None:
        assert path_key_commitment(_PATH_KEY, _SPACE_ID) == _PATH_COMMITMENT

    def test_path_key_matches_when_the_max_epoch_signature_covers_the_commitment_is_true(
        self,
    ) -> None:
        for epoch in range(3):
            assert path_key_matches(
                _PATH_KEY, _SPACE_ID, epoch, _COMMITMENTS[epoch], _stored_under(epoch)
            )

    def test_path_key_matches_when_the_server_returned_none_is_false(self) -> None:
        assert not path_key_matches(_PATH_KEY, _SPACE_ID, 1, _COMMITMENTS[1], None)

    def test_path_key_matches_when_the_rotator_key_is_unknown_is_false(self) -> None:
        stored = PathKeyCommitment(_PATH_COMMITMENT, _stored_under(1).signature, None)
        assert not path_key_matches(_PATH_KEY, _SPACE_ID, 1, _COMMITMENTS[1], stored)

    def test_path_key_matches_when_the_key_is_another_is_false(self) -> None:
        assert not path_key_matches(b"\x01" * 32, _SPACE_ID, 1, _COMMITMENTS[1], _stored_under(1))

    def test_path_key_matches_when_the_server_swapped_in_its_own_commitment_is_false(self) -> None:
        forged = PathKeyCommitment(
            path_key_commitment(b"\x01" * 32, _SPACE_ID),
            _stored_under(1).signature,
            _stored_under(1).rotator_public_key,
        )
        assert not path_key_matches(b"\x01" * 32, _SPACE_ID, 1, _COMMITMENTS[1], forged)

    def test_path_key_matches_when_the_signature_is_another_epochs_is_false(self) -> None:
        assert not path_key_matches(_PATH_KEY, _SPACE_ID, 1, _COMMITMENTS[1], _stored_under(2))


@pytest.mark.parametrize(
    "vector", _SPACE["envelope_plaintext_refusals"], ids=lambda vector: vector["id"]
)
def test_open_envelope_when_the_plaintext_is_not_the_strict_shape_is_refused(
    vector: dict[str, Any],
) -> None:
    with pytest.raises(SpaceEnvelopeError) as refused:
        _open(vector)
    assert refused.value.refusal is EnvelopeRefusal(vector["expect"])
