"""What the key-ring operations need to know, and the ring they keep.

The ring is the keys of an envelope: :class:`~rine._spaces.envelope_body.EnvelopeKeys`, the
path key and every epoch key the caller holds, newest epoch last. It is cached as that
envelope's strict JSON body, so the file a CLI writes is the file an SDK reads.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from rine._spaces.envelope_body import EnvelopeKeys, envelope_body, parse_envelope_body
from rine._utils import compact_json

if TYPE_CHECKING:
    from collections.abc import Mapping
    from datetime import datetime

    from rine._spaces.api import SpaceApi
    from rine.local_files.space_state import SpaceStateStore


@dataclass(frozen=True, slots=True)
class EncryptionSecret:
    """The private halves of one encryption key generation of the agent."""

    x25519_sk: bytes = field(repr=False)
    mlkem_sk: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class RecipientKeys:
    """An agent's current published encryption keys, as a sender seals to them."""

    enc_kid: str
    x25519_pk: bytes
    mlkem_pk: bytes


@dataclass(frozen=True, slots=True)
class SpaceIdentity:
    """The agent acting in a space, and the encryption keys it can open envelopes with.

    ``kid`` names the signing key and ``recipient`` the encryption keys a sender seals to now.
    ``encryption`` maps an ``enc_kid`` to its private keys; an envelope sealed to a kid missing
    from it cannot be opened.
    """

    agent_id: str
    kid: str
    signing_seed: bytes = field(repr=False)
    recipient: RecipientKeys
    encryption: Mapping[str, EncryptionSecret] = field(repr=False)


class KeyDirectory(Protocol):
    """Chain-verified public keys of agents; the client's key reads implement it."""

    def signing_key(self, kid: str, signed_at: datetime | None) -> bytes | None:
        """The Ed25519 key the agent held under ``kid`` when a row stamped ``signed_at`` was made.

        ``None`` when the key is not known or was not valid then.
        """

    def recipient(self, agent_id: str) -> RecipientKeys | None:
        """The agent's current encryption keys, or ``None`` when it has none to seal to."""


@dataclass(frozen=True, slots=True)
class RingContext:
    """One space as one agent works on it."""

    space_id: str
    api: SpaceApi
    me: SpaceIdentity
    directory: KeyDirectory
    state: SpaceStateStore


def ring_to_state(ring: EnvelopeKeys) -> dict[str, Any]:
    """The cache form of a ring."""
    state: dict[str, Any] = json.loads(envelope_body(ring))
    return state


def ring_from_state(state: Mapping[str, Any] | None, space_id: str) -> EnvelopeKeys | None:
    """The ring a cache holds for ``space_id``, or ``None`` when it holds none that parses."""
    if state is None:
        return None
    try:
        return parse_envelope_body(compact_json(dict(state)), space_id)
    except (TypeError, ValueError, RecursionError):
        return None
