"""Planning the files of one message: each becomes an entry, or a stub that stands in for a blob.

The inline-or-blob choice is made against the exact size the finished payload will have, because
a blob entry's size is known before the blob is uploaded. Nothing here touches the network.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from rine._files.client_errors import AttachmentNotGrantedError
from rine._files.entries import BLOB_ALG, INLINE_ENTRY_MAX, AttachmentKind
from rine._files.errors import InlineBudgetExceededError, ManifestInvalidError
from rine._files.format import cipher_size_for
from rine._files.names import media_type_problem, sender_name
from rine._files.payload import attach_to_payload, pick_kind, serialized_size
from rine._files.refusal import ManifestRefusal
from rine._files.types import Attachment, AttachmentInput
from rine._utils import to_base64url

if TYPE_CHECKING:
    from collections.abc import Sequence

DEFAULT_MEDIA_TYPE = "application/octet-stream"
_STUB_BLOB_ID = "00000000-0000-4000-8000-000000000000"
_STUB_B64U_32 = to_base64url(bytes(32))


@dataclass(frozen=True)
class _Source:
    """A file this call still has to seal and upload, with the entry fields every kind shares."""

    data: bytes
    common: dict[str, Any]


@dataclass(frozen=True)
class PlannedItem:
    """One file of the message: its entry, or the stub that stands in for a blob until it is up."""

    entry: dict[str, Any]
    source: _Source | None = None


def _text_of(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def entry_of(
    kind: AttachmentKind, common: dict[str, Any], extra: dict[str, Any]
) -> dict[str, Any]:
    """A manifest entry of ``kind`` from the shared fields and the kind's own."""
    return {"kind": kind.value, **common, **extra}


def blob_fields(
    blob_id: str, cipher_size: int, sha256_cipher: str, key: str, key_commit: str
) -> dict[str, Any]:
    """The fields only a blob entry has."""
    return {
        "blob_id": blob_id,
        "alg": BLOB_ALG,
        "cipher_size": cipher_size,
        "sha256_cipher": sha256_cipher,
        "key": key,
        "key_commit": key_commit,
    }


def _common(index: int, file: AttachmentInput) -> dict[str, Any]:
    named = sender_name(file.name)
    if named.name is None:
        raise ManifestInvalidError(ManifestRefusal.BAD_NAME, index)
    media_type = DEFAULT_MEDIA_TYPE if file.media_type is None else file.media_type
    if media_type_problem(media_type):
        raise ManifestInvalidError(ManifestRefusal.BAD_MEDIA_TYPE, index)
    common: dict[str, Any] = {
        "name": named.name,
        "media_type": media_type,
        "size": len(file.data),
        "sha256_plain": to_base64url(hashlib.sha256(file.data).digest()),
    }
    if file.replaces is not None:
        common["replaces"] = {"message_id": file.replaces.message_id, "index": file.replaces.index}
    return common


def _forwarded(attachment: Attachment) -> PlannedItem:
    """A received attachment sent on as it is: its entry, key included, and no ``replaces``."""
    if attachment.kind == AttachmentKind.BLOB.value and attachment.granted is False:
        raise AttachmentNotGrantedError(attachment.index)
    entry = attachment.manifest_entry()
    entry.pop("replaces", None)
    return PlannedItem(entry)


def _given(index: int, file: AttachmentInput) -> PlannedItem:
    """A file as the caller asked: inline text when forced, otherwise a blob stub."""
    common = _common(index, file)
    if file.inline is not True:
        stub = blob_fields(
            _STUB_BLOB_ID,
            cipher_size_for(len(file.data)),
            _STUB_B64U_32,
            _STUB_B64U_32,
            _STUB_B64U_32,
        )
        return PlannedItem(entry_of(AttachmentKind.BLOB, common, stub), _Source(file.data, common))
    text = _text_of(file.data)
    if text is None:
        raise ManifestInvalidError(ManifestRefusal.INLINE_TEXT_MISSING, index)
    if len(file.data) > INLINE_ENTRY_MAX:
        raise InlineBudgetExceededError(len(file.data), INLINE_ENTRY_MAX)
    return PlannedItem(entry_of(AttachmentKind.INLINE, common, {"text": text}))


def plan_items(
    payload: dict[str, Any], files: Sequence[AttachmentInput | Attachment]
) -> list[PlannedItem]:
    """Every file as an entry or a blob stub; files left to the client go inline while it fits."""
    items = [
        _forwarded(file) if isinstance(file, Attachment) else _given(index, file)
        for index, file in enumerate(files)
    ]
    for index, (file, item) in enumerate(zip(files, items, strict=True)):
        source = item.source
        if not isinstance(file, AttachmentInput) or file.inline is not None or source is None:
            continue
        text = _text_of(source.data)
        if text is None:
            continue
        trial = entry_of(AttachmentKind.INLINE, source.common, {"text": text})
        measured = [trial if i == index else other.entry for i, other in enumerate(items)]
        kind = pick_kind(
            utf8=True,
            size=len(file.data),
            force=False,
            serialized_if_inline=serialized_size(attach_to_payload(payload, measured)),
        )
        if kind == AttachmentKind.INLINE:
            items[index] = PlannedItem(trial)
    return items
