"""Creating a group's space: the first epoch, the path key, and the creator's own envelope.

The space's id is the group's id. The create body carries no id, yet the epoch signature covers
one, so both sides take the group's: a signature made over it verifies at the server and a
reader derives every key from it.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Literal

from rine._spaces.commitments import key_commitment, path_key_commitment, sign_epoch
from rine._spaces.envelope_body import EnvelopeKeys, EpochKey
from rine._spaces.envelopes import seal_envelope
from rine._spaces.ring_model import ring_to_state
from rine._spaces.wire_requests import EnvelopeUpload, EpochClaim

if TYPE_CHECKING:
    from rine._spaces.public import SpaceInfo
    from rine._spaces.session import SpaceSession

KEY_SIZE = 32


def create_space(session: SpaceSession, history: Literal["full", "from_join"]) -> SpaceInfo:
    """Make the space of the session's group, keyed at epoch 0, and keep the ring.

    Raises:
        SpaceExistsError: The group already has a space.
        SpaceNeedsClosedGroupError: The group is open.
        SpaceLimitError: The owner org holds the most spaces its tier allows.
    """
    space_id = session.target.group_id
    me = session.me
    path_key, epoch_key = os.urandom(KEY_SIZE), os.urandom(KEY_SIZE)
    path_commitment = path_key_commitment(path_key, space_id)
    commitment = key_commitment(epoch_key, space_id, 0)
    claim = EpochClaim(
        commitment, sign_epoch(me.signing_seed, space_id, 0, commitment, path_commitment), me.kid
    )
    ring = EnvelopeKeys(space_id, 0, path_key, (EpochKey(0, epoch_key),))
    sealed = seal_envelope(
        ring, me.agent_id, me.recipient.x25519_pk, me.recipient.mlkem_pk, me.signing_seed
    )
    own = EnvelopeUpload(0, me.recipient.enc_kid, sealed.sealed, sealed.signature, me.kid)
    space = session.api.create(history, claim, path_commitment, own)
    session.target.space_id = space.space_id
    session.state.store_ring(space.space_id, ring_to_state(ring))
    return space
