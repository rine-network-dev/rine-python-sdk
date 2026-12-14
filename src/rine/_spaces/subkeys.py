"""The two subkeys one epoch key yields: one for metadata, one for wrapping file keys."""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from rine._spaces._wire import META_INFO, WRAP_INFO, space_id_bytes

SUBKEY_SIZE = 32


@dataclass(frozen=True, slots=True)
class EpochSubkeys:
    """``meta_key`` seals ``enc_meta``; ``wrap_key`` seals the version's file key."""

    meta_key: bytes = field(repr=False)
    wrap_key: bytes = field(repr=False)


def _hkdf(epoch_key: bytes, space_id: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=SUBKEY_SIZE, salt=space_id, info=info).derive(
        epoch_key
    )


def derive_subkeys(epoch_key: bytes, space_id: str) -> EpochSubkeys:
    """``HKDF-SHA256(ikm = epoch_key, salt = space_id(16), info = label)`` for each purpose."""
    salt = space_id_bytes(space_id)
    return EpochSubkeys(
        meta_key=_hkdf(epoch_key, salt, META_INFO),
        wrap_key=_hkdf(epoch_key, salt, WRAP_INFO),
    )
