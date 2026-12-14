"""The version row a verifier reads, and what a version's signature covers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from rine._utils import from_base64url

if TYPE_CHECKING:
    from collections.abc import Mapping


class VersionState(StrEnum):
    """A version's state as the server reports it. Every state but the first two is a tombstone."""

    LIVE = "live"
    SUPERSEDED = "superseded"
    PRUNED = "pruned"
    PURGED = "purged"
    ERASED = "erased"
    EXPIRED = "expired"

    @property
    def holds_content(self) -> bool:
        """Whether the row still carries its ``enc_meta``; tombstone states keep only the hash."""
        return self in (VersionState.LIVE, VersionState.SUPERSEDED)


@dataclass(frozen=True, slots=True)
class VersionContent:
    """What a version's signature covers, besides the space id."""

    path_tag: str
    n: int
    sha256_cipher: bytes | None
    key_commit: bytes | None
    enc_meta_sha256: bytes
    key_epoch: int
    prev_version_hash: bytes | None


@dataclass(frozen=True, slots=True)
class VersionRow:
    """A ``VersionRead`` reduced to what verification needs.

    ``sha256_cipher`` and ``path_tag`` stay on the row in every state, because the signing input
    needs them; ``enc_meta`` and ``wrapped_file_key`` are ``None`` on tombstone states.
    """

    n: int
    state: VersionState
    path_tag: str
    key_epoch: int
    sha256_cipher: bytes | None
    key_commit: bytes | None
    enc_meta: bytes | None
    enc_meta_sha256: bytes
    wrapped_file_key: bytes | None
    prev_version_hash: bytes | None
    version_hash: bytes
    author_kid: str
    signature: bytes

    @property
    def content(self) -> VersionContent:
        """The signed fields of this row."""
        return VersionContent(
            path_tag=self.path_tag,
            n=self.n,
            sha256_cipher=self.sha256_cipher,
            key_commit=self.key_commit,
            enc_meta_sha256=self.enc_meta_sha256,
            key_epoch=self.key_epoch,
            prev_version_hash=self.prev_version_hash,
        )

    @classmethod
    def from_wire(cls, read: Mapping[str, object]) -> VersionRow:
        """Build a row from a ``VersionRead`` body (byte fields are unpadded base64url)."""

        def raw(key: str) -> bytes | None:
            value = read.get(key)
            return None if value is None else from_base64url(str(value))

        enc_meta_sha256 = raw("enc_meta_sha256")
        version_hash = raw("version_hash")
        signature = raw("signature")
        if enc_meta_sha256 is None or version_hash is None or signature is None:
            raise ValueError("a version row lacks enc_meta_sha256, version_hash or signature")
        return cls(
            n=int(str(read["n"])),
            state=VersionState(str(read["state"])),
            path_tag=str(read["path_tag"]),
            key_epoch=int(str(read["key_epoch"])),
            sha256_cipher=raw("sha256_cipher"),
            key_commit=raw("key_commit"),
            enc_meta=raw("enc_meta"),
            enc_meta_sha256=enc_meta_sha256,
            wrapped_file_key=raw("wrapped_file_key"),
            prev_version_hash=raw("prev_version_hash"),
            version_hash=version_hash,
            author_kid=str(read["author_kid"]),
            signature=signature,
        )
