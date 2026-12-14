"""Version signatures: what an author signs, the hash that chains it, and a row's status.

A signature attests a version's link to the one before it and every field of its slot, not the
content of the previous row. The ``version_hash`` over a version's signing input and signature
is what the next version stores as its ``prev_version_hash``.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rine._crypto.ed25519_strict import verify_ed25519_strict
from rine._spaces._wire import (
    SEP,
    VERSION_HASH_LABEL,
    VERSION_SIG_LABEL,
    ZERO32,
    sha256,
    space_id_bytes,
    u32,
    u64,
)
from rine._spaces.errors import VersionStatus
from rine._spaces.rows import VersionContent, VersionRow, VersionState
from rine._utils import lp


@dataclass(frozen=True, slots=True)
class SignedVersion:
    """An author's signature over a version, and the hash that chains it."""

    signature: bytes
    version_hash: bytes


def version_signing_input(space_id: str, content: VersionContent) -> bytes:
    """The bytes an author signs.

    ``label || 0x00 || space_id(16) || lp(ASCII(path_tag)) || u64(n) || sha256_cipher ||
    key_commit || enc_meta_sha256 || u32(key_epoch) || prev_version_hash``, where an absent
    ``sha256_cipher``, ``key_commit`` or ``prev_version_hash`` is 32 zero bytes.
    """
    return (
        VERSION_SIG_LABEL
        + SEP
        + space_id_bytes(space_id)
        + lp(content.path_tag.encode("ascii"))
        + u64(content.n)
        + (content.sha256_cipher or ZERO32)
        + (content.key_commit or ZERO32)
        + content.enc_meta_sha256
        + u32(content.key_epoch)
        + (content.prev_version_hash or ZERO32)
    )


def version_hash(signing_input: bytes, signature: bytes) -> bytes:
    """``SHA-256(label || 0x00 || signing_input || signature)``."""
    return sha256(VERSION_HASH_LABEL, SEP, signing_input, signature)


def sign_version(signing_seed: bytes, space_id: str, content: VersionContent) -> SignedVersion:
    """Sign a version as its author and compute the hash the next version chains from."""
    signing_input = version_signing_input(space_id, content)
    signature = Ed25519PrivateKey.from_private_bytes(signing_seed).sign(signing_input)
    return SignedVersion(signature, version_hash(signing_input, signature))


def recompute_row(space_id: str, row: VersionRow) -> tuple[bytes, bytes]:
    """The signing input and version hash a row's own fields yield."""
    signing_input = version_signing_input(space_id, row.content)
    return signing_input, version_hash(signing_input, row.signature)


def row_status(space_id: str, row: VersionRow, author_public_key: bytes | None) -> VersionStatus:
    """How far a row's author can be trusted.

    A known key decides: a strict verify gives ``verified``, anything else ``bad_signature``.
    With no key, a row the server marked erased is ``author_erased`` (nothing is left to check)
    and any other row is ``unverified``, which is quiet: it raises no alarm.
    """
    if author_public_key is None:
        if row.state is VersionState.ERASED:
            return VersionStatus.AUTHOR_ERASED
        return VersionStatus.UNVERIFIED
    signing_input = version_signing_input(space_id, row.content)
    if verify_ed25519_strict(author_public_key, signing_input, row.signature):
        return VersionStatus.VERIFIED
    return VersionStatus.BAD_SIGNATURE
