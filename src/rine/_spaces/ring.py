"""The ring of a space for one call: read the keys, rotate if due, fill pending seats.

Every space call that needs keys starts here. The order matters: a rotation comes before a fill,
so a fill never seals an epoch the recipient must not get.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._spaces.fill import fill_pending_envelopes
from rine._spaces.rotation import rotate_if_due

if TYPE_CHECKING:
    from rine._spaces.envelope_body import EnvelopeKeys
    from rine._spaces.ring_model import RingContext
    from rine._spaces.wire import SpaceKeys


def current_ring(ctx: RingContext) -> tuple[SpaceKeys, EnvelopeKeys]:
    """The server's keys and the caller's ring at their newest epoch, after any rotation and fill.

    Raises:
        SpaceKeysPendingError: The caller holds no key for the newest epoch yet.
        StaleEpochError: Another member rotated first, twice in a row.
    """
    keys, ring = rotate_if_due(ctx, ctx.api.keys())
    fill_pending_envelopes(ctx, keys, ring)
    return keys, ring
