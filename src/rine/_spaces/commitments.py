"""Epoch key commitments, the path key commitment, and the rotator's signature over both.

The server holds each epoch's commitment. A client accepts an epoch key only when it hashes to
that commitment and the rotation was signed by a key the rotator held when it signed. The path
key is fixed for the space's life, so it is committed to once, and every epoch signature covers
that commitment too: it never depends on one agent's key outliving the space.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rine._crypto.ed25519_strict import verify_ed25519_strict
from rine._spaces._wire import (
    EPOCH_SIG_LABEL,
    KEY_COMMIT_LABEL,
    PATH_COMMIT_LABEL,
    SEP,
    hmac_sha256,
    space_id_bytes,
    u32,
)


def key_commitment(epoch_key: bytes, space_id: str, epoch: int) -> bytes:
    """``HMAC-SHA256(epoch_key, label || 0x00 || space_id(16) || u32(epoch))``."""
    return hmac_sha256(epoch_key, KEY_COMMIT_LABEL, SEP, space_id_bytes(space_id), u32(epoch))


def epoch_key_matches(epoch_key: bytes, space_id: str, epoch: int, commitment: bytes) -> bool:
    """Whether ``epoch_key`` is the key ``commitment`` was made from, compared in constant time."""
    return hmac.compare_digest(key_commitment(epoch_key, space_id, epoch), commitment)


def path_key_commitment(path_key: bytes, space_id: str) -> bytes:
    """``HMAC-SHA256(path_key, label || 0x00 || space_id(16))``."""
    return hmac_sha256(path_key, PATH_COMMIT_LABEL, SEP, space_id_bytes(space_id))


def path_key_hash_matches(path_key: bytes, space_id: str, commitment: bytes) -> bool:
    """Whether ``path_key`` is the key ``commitment`` was made from, compared in constant time."""
    return hmac.compare_digest(path_key_commitment(path_key, space_id), commitment)


def epoch_signing_input(
    space_id: str, epoch: int, commitment: bytes, path_commitment: bytes
) -> bytes:
    """The bytes a rotator signs.

    ``label || 0x00 || space_id(16) || u32(epoch) || key_commitment || path_key_commitment``.
    """
    return (
        EPOCH_SIG_LABEL
        + SEP
        + space_id_bytes(space_id)
        + u32(epoch)
        + commitment
        + path_commitment
    )


def sign_epoch(
    signing_seed: bytes, space_id: str, epoch: int, commitment: bytes, path_commitment: bytes
) -> bytes:
    """The rotating agent's Ed25519 signature over its new epoch's two commitments."""
    key = Ed25519PrivateKey.from_private_bytes(signing_seed)
    return key.sign(epoch_signing_input(space_id, epoch, commitment, path_commitment))


def verify_epoch_signature(  # noqa: PLR0913 - a signature covers every one of these
    rotator_public_key: bytes,
    space_id: str,
    epoch: int,
    commitment: bytes,
    path_commitment: bytes,
    signature: bytes,
) -> bool:
    """Whether ``signature`` verifies strictly under the key the rotator held when it signed."""
    message = epoch_signing_input(space_id, epoch, commitment, path_commitment)
    return verify_ed25519_strict(rotator_public_key, message, signature)


@dataclass(frozen=True, slots=True)
class PathKeyCommitment:
    """The path key commitment as the server serves it, with what it is checked under.

    ``signature`` is the stored signature of the envelope's ``max_epoch`` and
    ``rotator_public_key`` the key its rotator held; ``None`` when no key is left or known.
    """

    commitment: bytes
    signature: bytes
    rotator_public_key: bytes | None


def path_key_matches(
    path_key: bytes,
    space_id: str,
    max_epoch: int,
    max_epoch_commitment: bytes,
    stored: PathKeyCommitment | None,
) -> bool:
    """Whether ``path_key`` is the key the space committed to, under ``max_epoch``'s signature.

    False when the server returned no commitment, when the rotator's key is unknown, when
    ``max_epoch``'s signature does not verify strictly over this commitment, or when the key
    does not hash to it. Epoch 0's rotator is never consulted.
    """
    if stored is None or stored.rotator_public_key is None:
        return False
    if not verify_epoch_signature(
        stored.rotator_public_key,
        space_id,
        max_epoch,
        max_epoch_commitment,
        stored.commitment,
        stored.signature,
    ):
        return False
    return path_key_hash_matches(path_key, space_id, stored.commitment)
