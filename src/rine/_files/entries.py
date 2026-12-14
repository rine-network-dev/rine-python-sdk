"""The shape of an attachment manifest entry and the limits that frame a message with files."""

from __future__ import annotations

from enum import StrEnum
from typing import NotRequired, TypedDict

#: The serialized payload (text and every inline entry) may not pass this many bytes.
INLINE_PAYLOAD_MAX = 49_152
#: The largest single file carried inline.
INLINE_ENTRY_MAX = 32_768
BLOB_ALG = "rine.v1.blob"
ATTACHMENTS_SCHEMA = "https://rine.network/schemas/v1/attachments.json"


class AttachmentKind(StrEnum):
    """Where an attachment's bytes live."""

    INLINE = "inline"
    BLOB = "blob"


class ReplacesRef(TypedDict):
    """The earlier message, and the zero-based manifest index in it, an entry supersedes."""

    message_id: str
    index: int


class _EntryBase(TypedDict):
    kind: str
    name: str
    media_type: str
    size: int
    sha256_plain: str
    replaces: NotRequired[ReplacesRef]


class InlineEntry(_EntryBase):
    """A UTF-8 text file carried in the payload."""

    text: str


class BlobEntry(_EntryBase):
    """An encrypted file in blob storage, with the key to open it."""

    blob_id: str
    alg: str
    cipher_size: int
    sha256_cipher: str
    key: str
    key_commit: str


AttachmentEntry = InlineEntry | BlobEntry
