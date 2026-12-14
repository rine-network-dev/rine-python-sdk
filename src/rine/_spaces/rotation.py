"""Rotating a space's keys when the server says rotation is due.

A rotation makes epoch ``e + 1`` with a fresh key. The path key is fixed for the space's life and
carries over. The POST holds only the commitment, its signature and the rotator's own envelope;
every other seat is filled afterwards (:mod:`rine._spaces.fill`). Another member may rotate
first: the loser reads the keys again and tries once more, if rotation is still due.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from rine._spaces.commitments import key_commitment, path_key_commitment, sign_epoch
from rine._spaces.envelope_body import EnvelopeKeys, EpochKey
from rine._spaces.envelopes import seal_envelope
from rine._spaces.ring_load import load_ring
from rine._spaces.ring_model import ring_to_state
from rine._spaces.server_errors import StaleEpochError
from rine._spaces.wire_requests import EnvelopeUpload, EpochClaim

if TYPE_CHECKING:
    from rine._spaces.ring_model import RingContext
    from rine._spaces.wire import SpaceKeys

_ATTEMPTS = 2


def _next_ring(ring: EnvelopeKeys) -> EnvelopeKeys:
    epoch = ring.max_epoch + 1
    return EnvelopeKeys(
        ring.space_id, epoch, ring.path_key, (*ring.epochs, EpochKey(epoch, os.urandom(32)))
    )


def _rotate_once(ctx: RingContext, ring: EnvelopeKeys) -> None:
    new = _next_ring(ring)
    epoch = new.max_epoch
    me = ctx.me
    commitment = key_commitment(new.epochs[-1].key, ctx.space_id, epoch)
    signature = sign_epoch(
        me.signing_seed,
        ctx.space_id,
        epoch,
        commitment,
        path_key_commitment(new.path_key, ctx.space_id),
    )
    sealed = seal_envelope(
        new, me.agent_id, me.recipient.x25519_pk, me.recipient.mlkem_pk, me.signing_seed
    )
    own = EnvelopeUpload(epoch, me.recipient.enc_kid, sealed.sealed, sealed.signature, me.kid)
    ctx.api.post_epoch(epoch, EpochClaim(commitment, signature, me.kid), own)
    ctx.state.store_ring(ctx.space_id, ring_to_state(new))


def rotate_if_due(ctx: RingContext, keys: SpaceKeys) -> tuple[SpaceKeys, EnvelopeKeys]:
    """Rotate while the server says it is due; give back the keys and the ring after it.

    Args:
        ctx: The space as the caller works on it.
        keys: The server's keys read, which the ring is checked against.

    Returns:
        The keys as the server holds them now, and the caller's ring at their newest epoch.

    Raises:
        SpaceKeysPendingError: The caller holds no key for the newest epoch, so it cannot rotate.
        StaleEpochError: Another member rotated first, twice in a row.
    """
    ring = load_ring(ctx, keys)
    for attempt in range(_ATTEMPTS):
        if not keys.rotation_due:
            return keys, ring
        try:
            _rotate_once(ctx, ring)
        except StaleEpochError:
            if attempt == _ATTEMPTS - 1:
                raise
        keys = ctx.api.keys()
        ring = load_ring(ctx, keys)
    return keys, ring
