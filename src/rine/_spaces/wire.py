"""The responses of the space and key routes, parsed and typed.

Byte fields of keys and envelopes are decoded to ``bytes`` here. Fields a reader does not use
are ignored, so the server can add members. The responses of entries, changes and usage are in
:mod:`rine._spaces.wire_entries`.
"""

from __future__ import annotations

from datetime import datetime  # noqa: TC003 - pydantic resolves field types at runtime
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from rine._utils import from_base64url, to_base64url


def _canonical_b64(value: object) -> bytes:
    if not isinstance(value, str):
        raise TypeError("a byte field is unpadded base64url text")
    raw = from_base64url(value)
    if to_base64url(raw) != value:
        raise ValueError("a byte field is not canonical unpadded base64url")
    return raw


Bytes = Annotated[bytes, BeforeValidator(_canonical_b64)]


class WireModel(BaseModel):
    model_config = ConfigDict(frozen=True, populate_by_name=True)


class SpaceRead(WireModel):
    """``GET /groups/{gid}/space``."""

    space_id: str
    group_id: str
    history: Literal["full", "from_join"]
    key_epoch: int
    state: str
    last_write_at: datetime | None
    pinned: bool
    pinned_since: datetime | None
    expires_at: datetime | None
    byte_count: int = Field(alias="bytes")
    entries: int
    rotation_due: bool


class EpochRow(WireModel):
    """One epoch's public record: its commitment and the rotator's signature."""

    epoch: int
    key_commitment: Bytes
    rotator_agent_id: str | None = None
    rotator_kid: str
    signature: Bytes
    created_at: datetime | None = None


class EnvelopeCandidate(WireModel):
    """An envelope served to the caller for the newest epoch, with who sealed it."""

    max_epoch: int
    sender_kid: str
    recipient_enc_kid: str
    sealed: Bytes
    signature: Bytes
    created_at: datetime | None = None


class PendingSeat(WireModel):
    """A seat without a usable envelope: ``have_epoch`` is its newest accepted one, if any."""

    agent_id: str
    have_epoch: int | None = None
    floor: int | None = None
    stale_enc_kid: bool = False


class SpaceKeys(WireModel):
    """``GET …/space/keys``."""

    epochs: list[EpochRow]
    path_key_commitment: Bytes | None
    my_envelopes: list[EnvelopeCandidate]
    my_floor: int | None = None
    pending: list[PendingSeat]
    rotation_due: bool

    @property
    def newest(self) -> EpochRow:
        """The newest epoch of the space."""
        return max(self.epochs, key=lambda row: row.epoch)
