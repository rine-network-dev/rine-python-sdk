"""Building and reading the payload that carries attachments.

The fallback line, the attachments digest, the payload-shape rules a sender applies, the inline
budget, the inline-or-blob choice and how a reader presents ``replaces``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from rine._files.entries import (
    ATTACHMENTS_SCHEMA,
    INLINE_ENTRY_MAX,
    INLINE_PAYLOAD_MAX,
    AttachmentKind,
)
from rine._files.errors import (
    ForbiddenCharacterError,
    InlineBudgetExceededError,
    PayloadShapeError,
    PayloadShapeRefusal,
    TextField,
)
from rine._files.names import strict_utf8
from rine._files.types import Attachment
from rine._utils import compact_json, from_base64url, lp

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping, Sequence

_DIGEST_LABEL = b"rine.v1.attachments-digest"
_FALLBACK_NAMES_SHOWN = 5
_KB = 1000
_MB = 1_000_000
_MB_TENTH = 100_000


def format_size(size: int) -> str:
    """``size`` bytes as ``N B``, whole ``KB`` (half up) below 1 MB, else ``MB`` to one decimal."""
    if size < _KB:
        return f"{size} B"
    if size < _MB:
        return f"{(size + _KB // 2) // _KB} KB"
    tenths = (size + _MB_TENTH // 2) // _MB_TENTH
    return f"{tenths // 10}.{tenths % 10} MB"


def _entries(items: Sequence[Mapping[str, Any] | Attachment]) -> list[Mapping[str, Any]]:
    """Manifest entries for entries or received :class:`Attachment` values alike."""
    return [i.manifest_entry() if isinstance(i, Attachment) else i for i in items]


def fallback_line(attachments: Sequence[Mapping[str, Any] | Attachment]) -> str:
    """``[N attachment(s): name (size), ...]``: at most five names, then ``+K more``.

    Takes manifest entries or the ``Attachment`` values of a received message.
    """
    entries = _entries(attachments)
    shown = [f"{e['name']} ({format_size(e['size'])})" for e in entries[:_FALLBACK_NAMES_SHOWN]]
    rest = len(entries) - len(shown)
    if rest > 0:
        shown.append(f"+{rest} more")
    noun = "attachment" if len(entries) == 1 else "attachments"
    return f"[{len(entries)} {noun}: {', '.join(shown)}]"


def strip_fallback(text: str, entries: Sequence[Mapping[str, Any]]) -> str:
    """``text`` without the fallback suffix, removed only when it is this manifest's own line."""
    line = fallback_line(entries)
    if text == line:
        return ""
    suffix = f"\n\n{line}"
    return text.removesuffix(suffix)


def attachments_digest(text: str, attachments: Sequence[Mapping[str, Any] | Attachment]) -> bytes:
    """The canonical digest of what a message attaches.

    ``SHA-256("rine.v1.attachments-digest" || 0x00 || lp(text) ||`` per entry ``lp(name) ||
    u64(size) || sha256_plain)``, with ``lp`` a 4-byte length then the bytes. Takes manifest
    entries or the ``Attachment`` values of a received message.

    Raises:
        ForbiddenCharacterError: ``text`` or a name holds a lone surrogate, which would otherwise
            digest like U+FFFD.
    """
    parts = [_DIGEST_LABEL, b"\x00", lp(strict_utf8(text))]
    for entry in _entries(attachments):
        parts.append(lp(strict_utf8(entry["name"])))
        parts.append(int(entry["size"]).to_bytes(8, "big"))
        parts.append(from_base64url(entry["sha256_plain"]))
    return hashlib.sha256(b"".join(parts)).digest()


def check_payload_shape(payload: object) -> dict[str, Any]:
    """``payload`` when it can take attachments, so a sender refuses before it uploads anything.

    Raises:
        PayloadShapeError: The payload is not a JSON object, already has an ``attachments`` key
            (never merged), or has a ``text`` that is not a string.
    """
    if not isinstance(payload, dict):
        raise PayloadShapeError(PayloadShapeRefusal.NEED_OBJECT_PAYLOAD)
    if "attachments" in payload:
        raise PayloadShapeError(PayloadShapeRefusal.KEY_RESERVED)
    if "text" in payload and not isinstance(payload["text"], str):
        raise PayloadShapeError(PayloadShapeRefusal.TEXT_NOT_STRING)
    return payload


def attach_to_payload(payload: object, entries: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What a sender signs: ``payload`` with the fallback line in ``text`` and the entries.

    Raises:
        PayloadShapeError: See :func:`check_payload_shape`.
    """
    payload = check_payload_shape(payload)
    line = fallback_line(entries)
    text = f"{payload['text']}\n\n{line}" if payload.get("text") else line
    return {**payload, "text": text, "attachments": list(entries)}


def serialized_size(payload: object) -> int:
    """The bytes of ``payload`` as the sealers write it: :func:`rine._utils.compact_json`.

    The inline budget counts exactly the plaintext that is signed and sealed.

    Raises:
        ForbiddenCharacterError: A string of ``payload`` holds a lone surrogate, which has no
            UTF-8 form. The check comes before any size is taken.
    """
    try:
        return len(compact_json(payload))
    except UnicodeEncodeError as error:
        raise ForbiddenCharacterError(TextField.PAYLOAD) from error


def ensure_inline_budget(payload: object) -> None:
    """Refuse a payload whose compact JSON is over ``INLINE_PAYLOAD_MAX`` bytes.

    Raises:
        ForbiddenCharacterError: A string of the payload holds a lone surrogate.
        InlineBudgetExceededError: The payload is over the budget.
    """
    size = serialized_size(payload)
    if size > INLINE_PAYLOAD_MAX:
        raise InlineBudgetExceededError(size, INLINE_PAYLOAD_MAX)


def pick_kind(*, utf8: bool, size: int, force: bool, serialized_if_inline: int) -> AttachmentKind:
    """Inline for UTF-8 text up to 32 KiB that fits the inline budget, else blob."""
    inline = (
        utf8
        and not force
        and size <= INLINE_ENTRY_MAX
        and serialized_if_inline <= INLINE_PAYLOAD_MAX
    )
    return AttachmentKind.INLINE if inline else AttachmentKind.BLOB


def payload_schema_for(blob_ids: Collection[str]) -> str | None:
    """The envelope ``payload_schema``: set only when blobs are attached, so inline stays quiet."""
    return ATTACHMENTS_SCHEMA if blob_ids else None


class ReplacesRender(StrEnum):
    """How a reader presents an entry's ``replaces``."""

    SAME_SENDER = "same_sender"
    FOREIGN = "foreign"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class ReplacesView:
    """The rendering and the flags SDK and MCP output carry."""

    render: ReplacesRender
    replaces_foreign: bool = False
    replaces_unresolved: bool = False


def resolve_replaces(current_sender: str, referenced_sender: str | None) -> ReplacesView:
    """How to present ``replaces``: a supersession only when the same agent sent both messages.

    ``referenced_sender`` is the sender of the message ``replaces`` names, or ``None`` when that
    message cannot be found.
    """
    if referenced_sender is None:
        return ReplacesView(ReplacesRender.UNRESOLVED, replaces_unresolved=True)
    if referenced_sender == current_sender:
        return ReplacesView(ReplacesRender.SAME_SENDER)
    return ReplacesView(ReplacesRender.FOREIGN, replaces_foreign=True)
