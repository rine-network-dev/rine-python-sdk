"""Getting the ring: from the cache when it still checks out, else from the served envelopes.

The server serves up to five envelope candidates for the newest epoch, from different senders.
Nothing in one is trusted until it opens and checks against the epoch commitments the server
holds, so one forged or broken candidate costs only the next try. A candidate sealed to an
encryption key this agent no longer holds cannot be opened by anyone, and the sender did nothing
wrong, so it is skipped without a word; the seat stays pending until a member seals to the key
the agent holds now. When no candidate works the reader reports each sender whose candidate it
could try and that failed, which makes the seat pending again.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._crypto.keys import agent_id_from_kid
from rine._spaces.commitments import PathKeyCommitment, path_key_hash_matches
from rine._spaces.envelopes import SealedEnvelope, check_epochs, open_envelope
from rine._spaces.errors import SpaceEnvelopeError, SpaceKeysPendingError
from rine._spaces.ring_model import ring_from_state, ring_to_state

if TYPE_CHECKING:
    from rine._spaces.envelope_body import EnvelopeKeys
    from rine._spaces.ring_model import RingContext
    from rine._spaces.wire import EnvelopeCandidate, SpaceKeys

#: A reader tries no more than this many candidates per epoch.
MAX_CANDIDATES = 5


def _commitments(keys: SpaceKeys) -> dict[int, bytes]:
    return {row.epoch: row.key_commitment for row in keys.epochs}


def _path_commitment(ctx: RingContext, keys: SpaceKeys) -> PathKeyCommitment | None:
    if keys.path_key_commitment is None:
        return None
    newest = keys.newest
    rotator_key = ctx.directory.signing_key(newest.rotator_kid, newest.created_at)
    return PathKeyCommitment(keys.path_key_commitment, newest.signature, rotator_key)


def _cached(ctx: RingContext, keys: SpaceKeys) -> EnvelopeKeys | None:
    """The cached ring when every key in it hashes to what the server holds.

    The rotator's signature is not asked for again: it was checked when the ring was stored, and
    the rotator's keys may be gone since (an erased org's are).
    """
    ring = ring_from_state(ctx.state.ring(ctx.space_id), ctx.space_id)
    if ring is None or ring.max_epoch != keys.newest.epoch or keys.path_key_commitment is None:
        return None
    try:
        check_epochs(
            ring,
            space_id=ctx.space_id,
            max_epoch=ring.max_epoch,
            floor=keys.my_floor or 0,
            commitments=_commitments(keys),
        )
    except SpaceEnvelopeError:
        return None
    if not path_key_hash_matches(ring.path_key, ctx.space_id, keys.path_key_commitment):
        return None
    return ring


def _open(
    ctx: RingContext, keys: SpaceKeys, path: PathKeyCommitment | None, candidate: EnvelopeCandidate
) -> EnvelopeKeys | None:
    secret = ctx.me.encryption[candidate.recipient_enc_kid]
    sender_key = ctx.directory.signing_key(candidate.sender_kid, candidate.created_at)
    if sender_key is None:
        return None
    try:
        return open_envelope(
            SealedEnvelope(candidate.sealed, candidate.signature),
            space_id=ctx.space_id,
            recipient_agent_id=ctx.me.agent_id,
            recipient_x25519_sk=secret.x25519_sk,
            recipient_mlkem_sk=secret.mlkem_sk,
            sender_public_key=sender_key,
            max_epoch=candidate.max_epoch,
            floor=keys.my_floor or 0,
            commitments=_commitments(keys),
            path_commitment=path,
        )
    except SpaceEnvelopeError:
        return None


def load_ring(ctx: RingContext, keys: SpaceKeys) -> EnvelopeKeys:
    """The caller's keys for the space's newest epoch, checked against ``keys``.

    Raises:
        SpaceKeysPendingError: No cached ring and no served envelope gives them. Every sender
            whose candidates were tried has been reported, so a member re-seals.
    """
    ring = _cached(ctx, keys)
    if ring is not None:
        return ring
    path = _path_commitment(ctx, keys)
    newest = keys.newest.epoch
    tried = [
        c
        for c in keys.my_envelopes[:MAX_CANDIDATES]
        if c.max_epoch == newest and c.recipient_enc_kid in ctx.me.encryption
    ]
    for candidate in tried:
        ring = _open(ctx, keys, path, candidate)
        if ring is not None:
            ctx.state.store_ring(ctx.space_id, ring_to_state(ring))
            return ring
    for sender in dict.fromkeys(agent_id_from_kid(c.sender_kid) for c in tried):
        ctx.api.reject_envelope(newest, sender)
    raise SpaceKeysPendingError
