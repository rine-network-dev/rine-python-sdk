"""Key envelopes: a space's path key and epoch keys, sealed to one agent and signed by the sender.

The seal is the ordinary ``hpke-hybrid-v2`` seal under the ``SpaceEnvelope`` context. The sender
signs the recipient, the epoch the envelope reaches and the hash of the sealed bytes, so the
server cannot serve an older envelope as the current one.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rine._crypto import hybrid
from rine._crypto.ed25519_strict import verify_ed25519_strict
from rine._crypto.seal_context import SpaceEnvelope
from rine._spaces._wire import ENVELOPE_SIG_LABEL, SEP, agent_id_bytes, sha256, space_id_bytes, u32
from rine._spaces.commitments import PathKeyCommitment, epoch_key_matches, path_key_matches
from rine._spaces.envelope_body import EnvelopeKeys, envelope_body, parse_envelope_body
from rine._spaces.errors import EnvelopeRefusal, SpaceEnvelopeError
from rine.errors import CryptoError

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass(frozen=True, slots=True)
class SealedEnvelope:
    """The two byte strings a sender stores: the sealed keys and its signature over them."""

    sealed: bytes
    signature: bytes


def envelope_signing_input(
    space_id: str, recipient_agent_id: str, max_epoch: int, sealed: bytes
) -> bytes:
    """The bytes a sender signs over a sealed envelope.

    ``label || 0x00 || space_id(16) || recipient_agent_id(16) || u32(max_epoch) ||
    SHA-256(sealed)``.
    """
    return (
        ENVELOPE_SIG_LABEL
        + SEP
        + space_id_bytes(space_id)
        + agent_id_bytes(recipient_agent_id)
        + u32(max_epoch)
        + sha256(sealed)
    )


def seal_envelope(
    keys: EnvelopeKeys,
    recipient_agent_id: str,
    recipient_x25519_pk: bytes,
    recipient_mlkem_pk: bytes,
    signing_seed: bytes,
) -> SealedEnvelope:
    """Seal ``keys`` to a recipient agent's encryption keys and sign the result as the sender.

    Raises:
        CryptoError: An id or epoch is out of range, or either recipient key is malformed.
    """
    context = SpaceEnvelope(keys.space_id, recipient_agent_id, keys.max_epoch)
    sealed = hybrid.seal(recipient_x25519_pk, recipient_mlkem_pk, envelope_body(keys), context)
    signing_input = envelope_signing_input(
        keys.space_id, recipient_agent_id, keys.max_epoch, sealed
    )
    return SealedEnvelope(
        sealed, Ed25519PrivateKey.from_private_bytes(signing_seed).sign(signing_input)
    )


def open_envelope(  # noqa: PLR0913 - a reader needs every one of these to check an envelope
    envelope: SealedEnvelope,
    *,
    space_id: str,
    recipient_agent_id: str,
    recipient_x25519_sk: bytes,
    recipient_mlkem_sk: bytes,
    sender_public_key: bytes,
    max_epoch: int,
    floor: int,
    commitments: Mapping[int, bytes],
    path_commitment: PathKeyCommitment | None,
) -> EnvelopeKeys:
    """Open an envelope, checking it in the order the refusals are ranked.

    Args:
        envelope: The sealed bytes and signature the server served.
        space_id: The space it was served for.
        recipient_agent_id: The reading agent.
        recipient_x25519_sk: The reader's X25519 private key.
        recipient_mlkem_sk: The reader's ML-KEM-768 private key.
        sender_public_key: The key the sender held when it signed.
        max_epoch: The epoch the envelope claims to reach, which the signature covers.
        floor: The oldest epoch the reader may hold keys for (``from_join`` history).
        commitments: The server-held key commitment of each epoch.
        path_commitment: The path key commitment as the server holds it, with ``max_epoch``'s
            signature and its rotator's key; ``None`` when the server returned none, which is
            refused.

    Returns:
        The keys, once the signature, the seal, ``max_epoch``, the floor, every epoch commitment
        and the path key commitment agree.

    Raises:
        SpaceEnvelopeError: The first check that fails; no key from the envelope is to be used.
    """
    signing_input = envelope_signing_input(
        space_id, recipient_agent_id, max_epoch, envelope.sealed
    )
    if not verify_ed25519_strict(sender_public_key, signing_input, envelope.signature):
        raise SpaceEnvelopeError(EnvelopeRefusal.BAD_SIGNATURE)
    context = SpaceEnvelope(space_id, recipient_agent_id, max_epoch)
    try:
        plain = hybrid.open(recipient_x25519_sk, recipient_mlkem_sk, envelope.sealed, context)
        keys = parse_envelope_body(plain, space_id)
    except (CryptoError, ValueError, RecursionError) as error:
        raise SpaceEnvelopeError(EnvelopeRefusal.SEAL_OPEN_FAILED) from error
    return check_keys(
        keys,
        space_id=space_id,
        max_epoch=max_epoch,
        floor=floor,
        commitments=commitments,
        path_commitment=path_commitment,
    )


def check_epochs(
    keys: EnvelopeKeys,
    *,
    space_id: str,
    max_epoch: int,
    floor: int,
    commitments: Mapping[int, bytes],
) -> EnvelopeKeys:
    """Check a ring's epochs against the commitments the server holds.

    Checks the ring's highest epoch, the epoch floor and every epoch key against its stored
    commitment. It does not check the path key (``check_keys`` does, after this) and consults no
    rotator's key, so a cached ring read back through this alone still opens a space whose
    rotator's keys are gone.

    Raises:
        SpaceEnvelopeError: ``max_epoch_mismatch``, ``epoch_below_floor`` or
            ``commitment_mismatch``, whichever comes first.
    """
    if max((e.epoch for e in keys.epochs), default=-1) != max_epoch or keys.max_epoch != max_epoch:
        raise SpaceEnvelopeError(EnvelopeRefusal.MAX_EPOCH_MISMATCH)
    if any(e.epoch < floor for e in keys.epochs):
        raise SpaceEnvelopeError(EnvelopeRefusal.EPOCH_BELOW_FLOOR)
    for entry in keys.epochs:
        commitment = commitments.get(entry.epoch)
        if commitment is None or not epoch_key_matches(
            entry.key, space_id, entry.epoch, commitment
        ):
            raise SpaceEnvelopeError(EnvelopeRefusal.COMMITMENT_MISMATCH)
    return keys


def check_keys(
    keys: EnvelopeKeys,
    *,
    space_id: str,
    max_epoch: int,
    floor: int,
    commitments: Mapping[int, bytes],
    path_commitment: PathKeyCommitment | None,
) -> EnvelopeKeys:
    """Check an opened ring against what the server holds, in the order the refusals are ranked.

    Raises:
        SpaceEnvelopeError: ``max_epoch_mismatch``, ``epoch_below_floor``,
            ``commitment_mismatch`` or ``path_key_mismatch``, whichever comes first.
    """
    check_epochs(
        keys, space_id=space_id, max_epoch=max_epoch, floor=floor, commitments=commitments
    )
    top = commitments.get(max_epoch)
    if top is None or not path_key_matches(
        keys.path_key, space_id, max_epoch, top, path_commitment
    ):
        raise SpaceEnvelopeError(EnvelopeRefusal.PATH_KEY_MISMATCH)
    return keys
