"""Byte conventions shared by every signed or authenticated space input.

Ids are the 16 raw uuid bytes, never the text form; ``n`` is a ``u64``, epochs are ``u32``;
a domain label is followed by ``0x00``; a variable-length field is ``lp``-prefixed where the
layout says so.
"""

from __future__ import annotations

import hashlib
import hmac

from rine._crypto.seal_context import MAX_SPACE_EPOCH, raw_uuid
from rine._utils import lp
from rine.errors import CryptoError

SEP = b"\x00"
ZERO32 = bytes(32)

PATH_LABEL = b"rine.v1.space-path"
META_INFO = b"rine.v1.space-meta"
WRAP_INFO = b"rine.v1.space-wrap"
KEY_COMMIT_LABEL = b"rine.v1.space-key-commit"
EPOCH_SIG_LABEL = b"rine.v1.space-epoch-sig"
PATH_COMMIT_LABEL = b"rine.v1.space-path-commit"
ENVELOPE_SIG_LABEL = b"rine.v1.space-env-sig"
VERSION_AAD_LABEL = b"rine.v1.space-version"
VERSION_SIG_LABEL = b"rine.v1.space-sig"
VERSION_HASH_LABEL = b"rine.v1.space-version-hash"


def space_id_bytes(space_id: str) -> bytes:
    """The 16 raw bytes of a canonical space id."""
    return raw_uuid(space_id, "space id")


def agent_id_bytes(agent_id: str) -> bytes:
    """The 16 raw bytes of a canonical agent id."""
    return raw_uuid(agent_id, "agent id")


def u32(value: int) -> bytes:
    """``value`` as a big-endian ``u32``; an epoch outside the range is refused."""
    if not 0 <= value < MAX_SPACE_EPOCH:
        raise CryptoError(f"space epoch out of range: {value}")
    return value.to_bytes(4, "big")


def u64(value: int) -> bytes:
    """``value`` as a big-endian ``u64``; a version number outside the range is refused."""
    if not 0 <= value < 2**64:
        raise CryptoError(f"space version number out of range: {value}")
    return value.to_bytes(8, "big")


def hmac_sha256(key: bytes, *parts: bytes) -> bytes:
    """HMAC-SHA256 of the concatenated ``parts``."""
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def sha256(*parts: bytes) -> bytes:
    """SHA-256 of the concatenated ``parts``."""
    return hashlib.sha256(b"".join(parts)).digest()


def version_aad(space_id: str, path_tag: str, n: int, key_epoch: int) -> bytes:
    """The associated data of a version's two AEADs, binding them to their slot.

    ``label || 0x00 || space_id(16) || lp(ASCII(path_tag)) || u64(n) || u32(key_epoch)``.
    """
    return (
        VERSION_AAD_LABEL
        + SEP
        + space_id_bytes(space_id)
        + lp(path_tag.encode("ascii"))
        + u64(n)
        + u32(key_epoch)
    )
