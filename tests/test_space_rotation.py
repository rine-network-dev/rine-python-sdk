"""Rotating a space's keys, and filling the seats a rotation leaves pending."""

from __future__ import annotations

import pytest

from rine._spaces import (
    EnvelopeKeys,
    SpaceKeysPendingError,
    epoch_key_matches,
    verify_epoch_signature,
)
from rine._spaces.fill import fill_pending_envelopes
from rine._spaces.ring import current_ring
from rine._spaces.ring_load import load_ring
from rine._spaces.rotation import rotate_if_due
from tests.space_fake_server import (
    KEY0,
    KEY1,
    SPACE_ID,
    FakeSpace,
    context,
    create_space,
    id_of,
    kid_of,
    rival_rotates,
)

POST_EPOCH = ("POST", "/epochs")
POST_ENVELOPES = ("POST", "/keys/envelopes")


def _space(seats: dict[str, int | None] | None = None, *, due: bool = True) -> FakeSpace:
    space = create_space("a", seats or {"a": 0, "b": 0, "c": 0}, KEY0)
    space.rotation_due = due
    return space


def _epochs(ring: EnvelopeKeys) -> list[int]:
    return [e.epoch for e in ring.epochs]


def test_rotate_if_due_when_due_posts_a_signed_next_epoch_and_keeps_the_old_keys():
    space = _space()
    ctx = context(space, "a")

    keys, ring = rotate_if_due(ctx, ctx.api.keys())

    assert [row["epoch"] for row in space.epochs] == [0, 1]
    assert keys.newest.epoch == ring.max_epoch == 1
    assert _epochs(ring) == [0, 1]
    assert ring.epochs[0].key == KEY0
    assert epoch_key_matches(ring.epochs[1].key, SPACE_ID, 1, keys.newest.key_commitment)
    assert keys.path_key_commitment is not None
    assert verify_epoch_signature(
        ctx.directory.signing_key(kid_of("a")) or b"",
        SPACE_ID,
        1,
        keys.newest.key_commitment,
        keys.path_key_commitment,
        keys.newest.signature,
    )


def test_rotate_if_due_when_due_stores_the_rotators_own_envelope_that_opens():
    space = _space()
    rotate_if_due(context(space, "a"), context(space, "a").api.keys())
    fresh = context(space, "a")

    ring = load_ring(fresh, fresh.api.keys())

    assert _epochs(ring) == [0, 1]


def test_rotate_if_due_when_not_due_posts_nothing():
    space = _space(due=False)
    ctx = context(space, "a")

    keys, ring = rotate_if_due(ctx, ctx.api.keys())

    assert POST_EPOCH not in space.calls
    assert keys.newest.epoch == ring.max_epoch == 0


def test_rotate_if_due_when_the_caller_holds_no_key_is_pending_and_posts_nothing():
    space = _space()
    ctx = context(space, "b")

    with pytest.raises(SpaceKeysPendingError):
        rotate_if_due(ctx, ctx.api.keys())

    assert POST_EPOCH not in space.calls


def test_rotate_if_due_when_a_rival_rotated_first_and_cleared_the_due_state_stops():
    space = _space()
    space.before_epoch = lambda s: rival_rotates(s, still_due=False)
    ctx = context(space, "a")

    keys, ring = rotate_if_due(ctx, ctx.api.keys())

    assert space.calls.count(POST_EPOCH) == 1
    assert [row["rotator_kid"] for row in space.epochs] == [kid_of("a"), kid_of("b")]
    assert keys.newest.epoch == ring.max_epoch == 1


def test_rotate_if_due_when_a_rival_rotated_first_and_it_is_still_due_rotates_once_more():
    space = _space()
    space.before_epoch = lambda s: rival_rotates(s, still_due=True)
    ctx = context(space, "a")

    keys, ring = rotate_if_due(ctx, ctx.api.keys())

    assert [row["epoch"] for row in space.epochs] == [0, 1, 2]
    assert keys.newest.epoch == ring.max_epoch == 2
    assert _epochs(ring) == [0, 1, 2]
    assert ring.epochs[1].key == KEY1


def test_fill_pending_envelopes_when_seats_are_pending_seals_the_ring_to_each():
    space = _space(due=False)
    ctx = context(space, "a")
    keys, ring = ctx.api.keys(), load_ring(ctx, ctx.api.keys())

    assert fill_pending_envelopes(ctx, keys, ring) == 2

    for name in ("b", "c"):
        reader = context(space, name)
        assert _epochs(load_ring(reader, reader.api.keys())) == [0]


def test_fill_pending_envelopes_when_a_seat_joined_later_leaves_out_older_epochs():
    space = _space({"a": 0, "b": 0, "c": 1})
    ctx = context(space, "a")
    keys, ring = rotate_if_due(ctx, ctx.api.keys())

    fill_pending_envelopes(ctx, keys, ring)

    late = context(space, "c")
    assert _epochs(load_ring(late, late.api.keys())) == [1]
    early = context(space, "b")
    assert _epochs(load_ring(early, early.api.keys())) == [0, 1]


def test_fill_pending_envelopes_when_a_seat_has_no_floor_yet_skips_it():
    space = _space({"a": 0, "b": None}, due=False)
    ctx = context(space, "a")
    keys, ring = ctx.api.keys(), load_ring(ctx, ctx.api.keys())

    assert fill_pending_envelopes(ctx, keys, ring) == 0
    assert POST_ENVELOPES not in space.calls


def test_fill_pending_envelopes_when_the_ring_is_behind_the_newest_epoch_fills_nothing():
    space = _space(due=False)
    ctx = context(space, "a")
    ring = load_ring(ctx, ctx.api.keys())
    rival_rotates(space, still_due=False)

    assert fill_pending_envelopes(ctx, ctx.api.keys(), ring) == 0


def test_fill_pending_envelopes_when_a_seat_was_filled_meanwhile_still_fills_the_rest():
    space = _space(due=False)
    ctx = context(space, "a")
    stale, ring = ctx.api.keys(), load_ring(ctx, ctx.api.keys())
    fill_pending_envelopes(ctx, stale, ring)
    space.envelopes = [e for e in space.envelopes if e.recipient != id_of("c")]

    assert fill_pending_envelopes(ctx, stale, ring) == 1

    reader = context(space, "c")
    assert _epochs(load_ring(reader, reader.api.keys())) == [0]


def test_fill_pending_envelopes_when_over_the_cap_fills_only_the_cap(monkeypatch):
    monkeypatch.setattr("rine._spaces.fill.MAX_FILLS_PER_CALL", 1)
    space = _space(due=False)
    ctx = context(space, "a")
    keys, ring = ctx.api.keys(), load_ring(ctx, ctx.api.keys())

    assert fill_pending_envelopes(ctx, keys, ring) == 1


def test_current_ring_when_rotation_is_due_rotates_before_it_fills():
    space = _space()
    ctx = context(space, "a")

    keys, ring = current_ring(ctx)

    assert space.calls.index(POST_EPOCH) < space.calls.index(POST_ENVELOPES)
    sealed_later = [e for e in space.envelopes if e.recipient in {id_of("b"), id_of("c")}]
    assert {e.max_epoch for e in sealed_later} == {1}
    assert keys.newest.epoch == ring.max_epoch == 1
