"""The public types of attachments: what a caller attaches, a reader sees and the server lists."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime  # noqa: TC003 - pydantic resolves field types at runtime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_serializer

from rine._files.refusal import ManifestRefusal  # noqa: TC001 - pydantic field type
from rine._utils import decode_base64url_32, to_base64url


@dataclass(frozen=True)
class AttachmentRef:
    """An earlier message and the zero-based manifest index in it that an attachment replaces."""

    message_id: str
    index: int


@dataclass(frozen=True)
class AttachmentInput:
    """A file to attach, as bytes: the client API never touches the filesystem.

    ``media_type`` is advisory, lowercase ``type/subtype``, and defaults to
    ``application/octet-stream``: it is never guessed from the name. ``inline`` is ``None`` to
    let the client choose (UTF-8 text up to 32 KiB that fits the inline budget goes in the payload,
    anything else becomes an encrypted blob), ``False`` to force a blob, ``True`` to force
    inline text.
    """

    name: str
    data: bytes
    media_type: str | None = None
    inline: bool | None = None
    replaces: AttachmentRef | None = None


class BlobRef(BaseModel):
    """What the server says about one blob a message carries (``MessageRead.blobs``)."""

    blob_id: str
    cipher_size: int
    state: str
    reason: str | None = None
    expires_at: datetime | None = None


class MalformedAttachments(BaseModel):
    """A received manifest that failed validation: show "malformed attachments", not its entries.

    ``reason`` is the first failing check and ``index`` the entry at fault, when one is.
    """

    model_config = ConfigDict(frozen=True)

    reason: ManifestRefusal
    index: int | None = None


class Attachment(BaseModel):
    """One attachment of a received message, from its verified, decrypted manifest.

    ``state`` and ``expires_at`` are the server's account of a blob, ``None`` when the message
    carried none. ``granted`` is ``False`` for a blob whose id the message's own list of blobs
    does not name: it is shown and never fetched. It is ``None`` when the message arrived without
    that list (a streamed frame): the grant is then asked of the server when the blob is opened.
    ``replaces_unresolved`` is ``True`` while the replaced message has not been looked up, and
    after a lookup that could not find it; ``replaces_foreign`` is ``True`` when it was found and
    another agent sent it. Only a replaced message of the same sender reads as a supersession.
    The key of a blob is kept off this model, out of ``repr`` and out of every dump: pass the
    attachment to ``send(attachments=...)`` to forward it, or to ``attachment_bytes`` to read it.
    """

    model_config = ConfigDict(frozen=True)

    index: int
    kind: Literal["inline", "blob"]
    name: str
    media_type: str
    size: int
    sha256_plain: bytes
    blob_id: str | None = None
    granted: bool | None = None
    state: str | None = None
    expires_at: datetime | None = None
    replaces: AttachmentRef | None = None
    replaces_foreign: bool = False
    replaces_unresolved: bool = False
    text: str | None = None
    _entry: dict[str, Any] = PrivateAttr(default_factory=dict)

    @classmethod
    def from_entry(
        cls, entry: dict[str, Any], *, index: int, granted: bool | None, blob: BlobRef | None
    ) -> Attachment:
        """The attachment a validated manifest ``entry`` describes; the entry is kept to forward.

        ``blob`` is the server's account of a blob entry, when the message listed it.

        Raises:
            ValueError: ``sha256_plain`` is not a canonical 32-byte digest (the manifest was not
                validated).
        """
        digest = decode_base64url_32(entry["sha256_plain"])
        if digest is None:
            raise ValueError("sha256_plain is not a 32-byte base64url digest")
        replaces = entry.get("replaces")
        attachment = cls(
            index=index,
            kind=entry["kind"],
            name=entry["name"],
            media_type=entry["media_type"],
            size=entry["size"],
            sha256_plain=digest,
            blob_id=entry.get("blob_id"),
            granted=granted,
            state=None if blob is None else blob.state,
            expires_at=None if blob is None else blob.expires_at,
            replaces=None
            if replaces is None
            else AttachmentRef(replaces["message_id"], replaces["index"]),
            replaces_unresolved=replaces is not None,
            text=entry.get("text"),
        )
        attachment._entry = entry
        return attachment

    @field_serializer("sha256_plain", when_used="json")
    def _serialize_digest(self, value: bytes) -> str:
        return to_base64url(value)

    def manifest_entry(self) -> dict[str, Any]:
        """The signed manifest entry this was read from, key included; for forwarding."""
        return copy.deepcopy(self._entry)


class FilesSegments(BaseModel):
    """Bytes charged to the org, by where they came from."""

    space_current: int = 0
    superseded: int = 0
    attachments_sent: int = 0


class FilesUsage(BaseModel):
    """The org's file storage (``GET /org/files/usage``); members the server adds stay readable."""

    model_config = ConfigDict(extra="allow")

    used_bytes: int
    limit_bytes: int
    frees_at: datetime | None = None
    segments: FilesSegments = Field(default_factory=FilesSegments)
    pending_bytes: int = 0
    by_space: list[dict[str, Any]] = Field(default_factory=list)
    by_agent: list[dict[str, Any]] = Field(default_factory=list)
    by_payer: list[dict[str, Any]] = Field(default_factory=list)
    expiring: dict[str, Any] = Field(default_factory=dict)
    suggestions: list[dict[str, Any]] = Field(default_factory=list)
    egress_today: int = 0
    uploads_today: int = 0


class BlobSpace(BaseModel):
    """The space version a blob belongs to."""

    group_id: str
    path_tag: str
    n: int


class BlobRow(BaseModel):
    """One of the caller's uploads (``GET /blobs``)."""

    blob_id: str
    purpose: Literal["attachment", "space"]
    cipher_size: int
    charged_bytes: int
    state: str
    reason: str | None = None
    created_at: datetime
    expires_at: datetime | None = None
    message_ids: list[str] = Field(default_factory=list)
    space: BlobSpace | None = None


class BlobPage(BaseModel):
    """A page of the caller's uploads, newest first; ``next_cursor`` is ``None`` on the last."""

    items: list[BlobRow]
    next_cursor: str | None = None
