"""Reading a space's ring: cache, envelope candidates, forged envelopes and reject."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from rine._crypto.certs import VerifiedAgentKeys
from rine._crypto.keys import make_kid
from rine._spaces import EnvelopeKeys, EpochKey, SpaceKeysPendingError, seal_envelope
from rine._spaces.identity import HttpKeyDirectory
from rine._spaces.ring_load import MAX_CANDIDATES, load_ring
from rine._spaces.ring_model import ring_to_state
from rine._utils import to_base64url
from tests.space_fake_server import (
    SPACE_ID,
    Directory,
    FakeSpace,
    StoredEnvelope,
    agent_secrets_of,
    context,
    create_space,
    id_of,
    kid_of,
)

AGENT = "11111111-2222-4333-8444-555555555555"
EPOCH_KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
REJECT = ("POST", "/keys/envelopes/reject")


def _space() -> FakeSpace:
    return create_space("a", {"a": 0, "b": 0, "c": 0}, EPOCH_KEY)


def _ring(space: FakeSpace, *, epoch_key: bytes = EPOCH_KEY, path_key: bytes | None = None):
    return EnvelopeKeys(SPACE_ID, 0, path_key or space.path_key, (EpochKey(0, epoch_key),))


def _give(
    space: FakeSpace, sender: str, recipient: str, keys: EnvelopeKeys, *, as_kid: str | None = None
) -> None:
    """Seal ``keys`` to ``recipient`` with ``sender``'s signing key, under ``as_kid`` if given."""
    to = agent_secrets_of(recipient)
    sealed = seal_envelope(
        keys, id_of(recipient), to.x25519_pk, to.mlkem_pk, agent_secrets_of(sender).ed_seed
    )
    space.envelopes.append(
        StoredEnvelope(
            0,
            as_kid or kid_of(sender),
            id_of(recipient),
            kid_of(recipient),
            to_base64url(sealed.sealed),
            to_base64url(sealed.signature),
        )
    )


def test_load_ring_when_a_valid_envelope_is_served_returns_and_caches_the_ring():
    space = _space()
    _give(space, "a", "b", _ring(space))
    ctx = context(space, "b")

    ring = load_ring(ctx, ctx.api.keys())

    assert ring.epochs == (EpochKey(0, EPOCH_KEY),)
    assert ctx.state.ring(SPACE_ID) == ring_to_state(ring)


def test_load_ring_when_the_ring_is_cached_needs_no_envelope():
    space = _space()
    _give(space, "a", "b", _ring(space))
    ctx = context(space, "b")
    load_ring(ctx, ctx.api.keys())
    space.envelopes.clear()

    assert load_ring(ctx, ctx.api.keys()).epochs == (EpochKey(0, EPOCH_KEY),)


def test_load_ring_when_the_cache_holds_a_wrong_key_reads_the_envelope_instead():
    space = _space()
    _give(space, "a", "b", _ring(space))
    ctx = context(space, "b")
    ctx.state.store_ring(SPACE_ID, ring_to_state(_ring(space, epoch_key=OTHER_KEY)))

    ring = load_ring(ctx, ctx.api.keys())

    assert ring.epochs == (EpochKey(0, EPOCH_KEY),)
    assert ctx.state.ring(SPACE_ID) == ring_to_state(ring)


def test_load_ring_when_the_first_candidate_is_forged_takes_the_next_and_reports_nobody():
    space = _space()
    forged = _ring(space, epoch_key=OTHER_KEY)
    _give(space, "a", "b", forged, as_kid=kid_of("c"))
    _give(space, "a", "b", _ring(space))
    ctx = context(space, "b")

    ring = load_ring(ctx, ctx.api.keys())

    assert ring.epochs == (EpochKey(0, EPOCH_KEY),)
    assert REJECT not in space.calls


@pytest.mark.parametrize(
    "keys_for",
    [
        pytest.param(lambda s: _ring(s, epoch_key=OTHER_KEY), id="commitment_mismatch"),
        pytest.param(lambda s: _ring(s, path_key=OTHER_KEY), id="path_key_mismatch"),
    ],
)
def test_load_ring_when_every_candidate_is_wrong_is_pending_and_rejects_the_senders(keys_for):
    space = _space()
    _give(space, "a", "b", keys_for(space))
    _give(space, "c", "b", keys_for(space))
    ctx = context(space, "b")

    with pytest.raises(SpaceKeysPendingError):
        load_ring(ctx, ctx.api.keys())

    assert space.calls.count(REJECT) == 2
    assert all(e.rejected for e in space.envelopes if e.recipient == id_of("b"))
    assert ctx.state.ring(SPACE_ID) is None
    assert id_of("b") in [seat["agent_id"] for seat in ctx.api.keys().model_dump()["pending"]]


def test_load_ring_when_the_envelope_is_forged_by_an_outsider_is_pending():
    space = _space()
    _give(space, "a", "b", _ring(space), as_kid=kid_of("c"))
    ctx = context(space, "b")

    with pytest.raises(SpaceKeysPendingError):
        load_ring(ctx, ctx.api.keys())

    assert space.calls.count(REJECT) == 1
    assert ctx.state.ring(SPACE_ID) is None


def test_load_ring_when_the_envelope_is_sealed_to_a_key_the_reader_lacks_is_pending():
    space = _space()
    _give(space, "a", "b", _ring(space))
    space.envelopes[-1].enc_kid = "rine:00000000-0000-0000-0000-000000000000#7"
    ctx = context(space, "b")

    with pytest.raises(SpaceKeysPendingError):
        load_ring(ctx, ctx.api.keys())

    assert REJECT not in space.calls
    assert not space.envelopes[-1].rejected


def test_load_ring_when_candidates_are_sealed_to_an_unheld_and_a_held_key_rejects_only_the_held():
    space = _space()
    _give(space, "c", "b", _ring(space))
    space.envelopes[-1].enc_kid = "rine:00000000-0000-0000-0000-000000000000#7"
    _give(space, "a", "b", _ring(space, epoch_key=OTHER_KEY))
    ctx = context(space, "b")

    with pytest.raises(SpaceKeysPendingError):
        load_ring(ctx, ctx.api.keys())

    assert space.calls.count(REJECT) == 1
    assert [e.rejected for e in space.envelopes if e.recipient == id_of("b")] == [False, True]


def test_load_ring_when_no_envelope_is_served_is_pending_without_a_reject():
    space = _space()
    ctx = context(space, "b")

    with pytest.raises(SpaceKeysPendingError):
        load_ring(ctx, ctx.api.keys())

    assert REJECT not in space.calls


def test_load_ring_when_the_valid_candidate_is_past_the_cap_is_not_tried():
    space = _space()
    _give(space, "a", "b", _ring(space), as_kid=kid_of("c"))
    _give(space, "a", "b", _ring(space))
    ctx = context(space, "b")
    keys = ctx.api.keys()
    forged, valid = keys.my_envelopes
    served = keys.model_copy(update={"my_envelopes": [forged] * MAX_CANDIDATES + [valid]})

    with pytest.raises(SpaceKeysPendingError):
        load_ring(ctx, served)


BEFORE = datetime(2026, 11, 30, tzinfo=UTC)
AFTER = datetime(2026, 12, 2, tzinfo=UTC)


@pytest.mark.parametrize("retired", ["a", "c"], ids=["rotator", "sender"])
def test_load_ring_when_a_key_ended_before_the_row_it_signed_is_pending_and_rejects(retired):
    space = _space()
    _give(space, "c", "b", _ring(space))
    ctx = replace(context(space, "b"), directory=Directory({kid_of(retired): BEFORE}))

    with pytest.raises(SpaceKeysPendingError):
        load_ring(ctx, ctx.api.keys())

    assert space.calls.count(REJECT) == 1


def test_load_ring_when_the_keys_ended_after_the_rows_they_signed_opens_the_ring():
    space = _space()
    _give(space, "c", "b", _ring(space))
    ctx = replace(
        context(space, "b"), directory=Directory({kid_of("a"): AFTER, kid_of("c"): AFTER})
    )

    assert load_ring(ctx, ctx.api.keys()).epochs == (EpochKey(0, EPOCH_KEY),)


def test_load_ring_when_the_cache_matches_the_commitments_trusts_it_without_the_rotators_key():
    space = _space()
    ctx = replace(context(space, "b"), directory=Directory({kid_of("a"): BEFORE}))
    ctx.state.store_ring(SPACE_ID, ring_to_state(_ring(space)))

    assert load_ring(ctx, ctx.api.keys()).epochs == (EpochKey(0, EPOCH_KEY),)
    assert REJECT not in space.calls


def test_load_ring_when_the_cached_path_key_no_longer_matches_discards_it():
    space = _space()
    _give(space, "a", "b", _ring(space))
    ctx = context(space, "b")
    ctx.state.store_ring(SPACE_ID, ring_to_state(_ring(space, path_key=OTHER_KEY)))

    ring = load_ring(ctx, ctx.api.keys())

    assert ring.path_key == space.path_key
    assert ctx.state.ring(SPACE_ID) == ring_to_state(ring)


def _verified_keys(key_gen: int, *, superseded_at=None, revoked_at=None) -> VerifiedAgentKeys:
    return VerifiedAgentKeys(
        agent_id=AGENT,
        org_id="org",
        branch="b",
        key_gen=key_gen,
        signing_public_key=bytes([key_gen]) * 32,
        encryption_public_key=b"",
        pq_encryption_public_key=b"",
        mls_public_key=b"",
        org_signing_public_key=b"",
        superseded_at=superseded_at,
        revoked_at=revoked_at,
    )


def _directory(monkeypatch, current: VerifiedAgentKeys, past: VerifiedAgentKeys | None = None):
    fetches: list[int | None] = []

    def fetch(_http, _agent, *, gen=None):
        fetches.append(gen)
        return (past if gen is not None and past else current), True

    monkeypatch.setattr("rine._spaces.identity.get_agent_keys_sync", fetch)
    return HttpKeyDirectory(object()), fetches  # type: ignore[arg-type]


def test_signing_key_when_the_generation_was_superseded_signs_only_for_rows_before_it(monkeypatch):
    past = _verified_keys(1, superseded_at=datetime(2026, 12, 1, tzinfo=UTC))
    directory, fetches = _directory(monkeypatch, _verified_keys(2), past)
    kid = make_kid(AGENT, 1)

    assert (
        directory.signing_key(kid, datetime(2026, 11, 30, tzinfo=UTC)) == past.signing_public_key
    )
    assert directory.signing_key(kid, datetime(2026, 12, 2, tzinfo=UTC)) is None
    assert directory.signing_key(kid, None) is None
    assert fetches == [None, 1]


def test_signing_key_when_the_agent_was_revoked_signs_only_for_rows_before_it(monkeypatch):
    current = _verified_keys(2, revoked_at=datetime(2026, 12, 1, tzinfo=UTC))
    directory, _ = _directory(monkeypatch, current)
    kid = make_kid(AGENT, 2)

    assert directory.signing_key(kid, datetime(2026, 11, 30, tzinfo=UTC)) == (
        current.signing_public_key
    )
    assert directory.signing_key(kid, datetime(2026, 12, 2, tzinfo=UTC)) is None


def test_signing_key_when_the_generation_is_current_and_unrevoked_signs_for_any_time(monkeypatch):
    current = _verified_keys(2)
    directory, _ = _directory(monkeypatch, current)

    assert directory.signing_key(make_kid(AGENT, 2), None) == current.signing_public_key
