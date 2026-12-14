"""The request bodies of the space routes, as typed values that know their wire form.

Byte fields are unpadded base64url on the wire. Nothing here signs or seals anything: these
carry what the crypto of this package already produced.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from rine._utils import to_base64url

if TYPE_CHECKING:
    from collections.abc import Mapping


def _b64(data: bytes | None) -> str | None:
    return None if data is None else to_base64url(data)


@dataclass(frozen=True, slots=True)
class EpochClaim:
    """A rotation's key commitment and its signature, as the rotator's ``kid`` made it."""

    key_commitment: bytes
    signature: bytes
    kid: str

    def to_wire(self) -> dict[str, Any]:
        """The ``epoch`` member of a create body, or the members of an epoch body."""
        return {
            "key_commitment": to_base64url(self.key_commitment),
            "signature": to_base64url(self.signature),
            "kid": self.kid,
        }


@dataclass(frozen=True, slots=True)
class EnvelopeUpload:
    """One sealed envelope: to ``recipient_agent_id``, or the sender's own (no recipient)."""

    max_epoch: int
    recipient_enc_kid: str
    sealed: bytes
    signature: bytes
    kid: str
    recipient_agent_id: str | None = None

    def to_wire(self) -> dict[str, Any]:
        """The envelope as a batch item, or as the own envelope of a create or epoch body."""
        body: dict[str, Any] = {
            "max_epoch": self.max_epoch,
            "recipient_enc_kid": self.recipient_enc_kid,
            "sealed": to_base64url(self.sealed),
            "signature": to_base64url(self.signature),
            "kid": self.kid,
        }
        if self.recipient_agent_id is not None:
            body["recipient_agent_id"] = self.recipient_agent_id
        return body


@dataclass(frozen=True, slots=True)
class WriteVersion:
    """A signed version to write, or the signed tombstone of a purge, with its group post.

    ``notice`` is the body of the group post that announces the write, already encrypted in the
    group's own mode.
    """

    enc_meta: bytes
    key_epoch: int
    signature: bytes
    kid: str
    notice: Mapping[str, Any]
    blob_id: str | None = None
    wrapped_file_key: bytes | None = None
    key_commit: bytes | None = None
    prev_version_hash: bytes | None = None

    def to_wire(self) -> dict[str, Any]:
        """The ``WriteVersion`` body."""
        return {
            "blob_id": self.blob_id,
            "enc_meta": _b64(self.enc_meta),
            "wrapped_file_key": _b64(self.wrapped_file_key),
            "key_commit": _b64(self.key_commit),
            "key_epoch": self.key_epoch,
            "prev_version_hash": _b64(self.prev_version_hash),
            "signature": _b64(self.signature),
            "kid": self.kid,
            "notice": dict(self.notice),
        }
