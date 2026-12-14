"""Who is acting in a space, and how the public keys of the other members are found.

An agent's private keys are the generation on disk; an envelope sealed to a retired generation
cannot be opened, and the ring skips it without blaming its sender. A kid names the
generation of a signing key, and a past generation is read from the key history through the
chain-verified reads the rest of the SDK uses, so nothing here trusts the server's word for a key.
A key signs only for what was stamped while it was valid, so a retired or revoked generation
cannot vouch for a row dated after it ended.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._crypto._agent_keys import fetch_recipient_keys_sync, get_agent_keys_sync
from rine._crypto.certs import signed_within_validity
from rine._crypto.keys import load_agent_keys, make_kid, parse_kid
from rine._spaces.ring_model import EncryptionSecret, RecipientKeys, SpaceIdentity
from rine.errors import CryptoError, NotFoundError

if TYPE_CHECKING:
    from datetime import datetime

    from rine._crypto.certs import VerifiedAgentKeys
    from rine._http import SyncHttpClient

#: A key that cannot be had (a refused chain included) is the same answer for every reader.
_NO_KEY = (CryptoError, NotFoundError)


def space_identity(config_dir: str, agent_id: str) -> SpaceIdentity:
    """The acting agent, from the leaf keys of its current generation on this device.

    Raises:
        CryptoError: The agent's keys are missing or unreadable.
    """
    keys = load_agent_keys(config_dir, agent_id)
    kid = make_kid(agent_id, keys.key_gen)
    return SpaceIdentity(
        agent_id=agent_id,
        kid=kid,
        signing_seed=keys.signing.private_key,
        recipient=RecipientKeys(kid, keys.encryption.public_key, keys.pq_encryption.public_key),
        encryption={
            kid: EncryptionSecret(keys.encryption.private_key, keys.pq_encryption.private_key)
        },
    )


class HttpKeyDirectory:
    """Chain-verified public keys of agents, read over one HTTP client.

    A signing key is looked up by its kid and kept for the life of the directory, because a kid
    names one key forever; whether it was valid at a given time is decided on every call, so the
    cache holds keys and never a verdict. Encryption keys are always read fresh: a seal made to a
    key the recipient has since rotated away from cannot be opened.
    """

    def __init__(self, http: SyncHttpClient) -> None:
        """Read keys with ``http``."""
        self._http = http
        self._signing: dict[str, tuple[VerifiedAgentKeys, bool] | None] = {}

    def signing_key(self, kid: str, signed_at: datetime | None) -> bytes | None:
        """The Ed25519 key the agent held under ``kid`` when ``signed_at`` stamped its row.

        ``None`` when no key is known, when the key was not yet or no longer valid at
        ``signed_at``, or when there is no stamp to check a retired key against.
        """
        if kid not in self._signing:
            self._signing[kid] = self._read_signing_key(kid)
        read = self._signing[kid]
        if read is None:
            return None
        keys, historical = read
        if not signed_within_validity(keys, signed_at, historical=historical):
            return None
        return keys.signing_public_key

    def recipient(self, agent_id: str) -> RecipientKeys | None:
        """The agent's current encryption keys, or ``None`` when it has none to seal to."""
        try:
            keys = fetch_recipient_keys_sync(self._http, agent_id)
        except _NO_KEY:
            return None
        return RecipientKeys(
            make_kid(agent_id, keys.key_gen),
            keys.encryption_public_key,
            keys.pq_encryption_public_key,
        )

    def _read_signing_key(self, kid: str) -> tuple[VerifiedAgentKeys, bool] | None:
        """The keys under ``kid``, and whether that generation is a past one."""
        try:
            ref = parse_kid(kid)
            keys, _ = get_agent_keys_sync(self._http, ref.agent_id)
            historical = keys.key_gen != ref.key_gen
            if historical:
                keys, _ = get_agent_keys_sync(self._http, ref.agent_id, gen=ref.key_gen)
        except _NO_KEY:
            return None
        return keys, historical
