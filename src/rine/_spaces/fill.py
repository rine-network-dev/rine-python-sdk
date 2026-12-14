"""Sealing the ring to the seats that have no key for the newest epoch yet.

Any member that holds the ring does this as a side effect of a space call, after rotation, so a
fill never hands out an epoch the recipient must not get. A seat gets the epochs from its own
floor up: under ``from_join`` it never receives a key older than its join.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._spaces.envelope_body import EnvelopeKeys
from rine._spaces.envelopes import seal_envelope
from rine._spaces.server_errors import (
    EnvelopeExistsError,
    EpochBeforeJoinError,
    RecipientNotSeatedError,
)
from rine._spaces.wire_requests import EnvelopeUpload

if TYPE_CHECKING:
    from rine._spaces.ring_model import RingContext
    from rine._spaces.wire import PendingSeat, SpaceKeys

#: Seats filled per call, so a call that finds a large group pending stays bounded.
MAX_FILLS_PER_CALL = 50

#: A seat or an envelope another member changed since the keys were read. The next call sees it.
_RACES = (EnvelopeExistsError, RecipientNotSeatedError, EpochBeforeJoinError)


def _envelope(ctx: RingContext, ring: EnvelopeKeys, seat: PendingSeat) -> EnvelopeUpload | None:
    if seat.agent_id == ctx.me.agent_id or seat.floor is None:
        return None
    recipient = ctx.directory.recipient(seat.agent_id)
    epochs = tuple(e for e in ring.epochs if e.epoch >= seat.floor)
    if recipient is None or not epochs:
        return None
    keys = EnvelopeKeys(ring.space_id, ring.max_epoch, ring.path_key, epochs)
    sealed = seal_envelope(
        keys, seat.agent_id, recipient.x25519_pk, recipient.mlkem_pk, ctx.me.signing_seed
    )
    return EnvelopeUpload(
        ring.max_epoch,
        recipient.enc_kid,
        sealed.sealed,
        sealed.signature,
        ctx.me.kid,
        recipient_agent_id=seat.agent_id,
    )


def fill_pending_envelopes(ctx: RingContext, keys: SpaceKeys, ring: EnvelopeKeys) -> int:
    """Seal ``ring`` to the pending seats, at most :data:`MAX_FILLS_PER_CALL` of them.

    The server takes a batch whole or not at all. A refusal that only means another member got
    there first sends the same seats one by one, so one raced seat does not hold up the rest.

    Args:
        ctx: The space as the caller works on it.
        keys: The server's keys just read, which name the pending seats.
        ring: The caller's ring, which must be at the newest epoch.

    Returns:
        How many envelopes the server took.
    """
    if ring.max_epoch != keys.newest.epoch:
        return 0
    uploads = [u for seat in keys.pending if (u := _envelope(ctx, ring, seat)) is not None]
    uploads = uploads[:MAX_FILLS_PER_CALL]
    if not uploads:
        return 0
    try:
        ctx.api.post_envelopes(uploads)
    except _RACES:
        return sum(_post_one(ctx, upload) for upload in uploads)
    return len(uploads)


def _post_one(ctx: RingContext, upload: EnvelopeUpload) -> int:
    try:
        ctx.api.post_envelopes([upload])
    except _RACES:
        return 0
    return 1
