"""The validation every reader runs over a received attachment manifest.

The manifest is the ``attachments`` array inside the signed, sealed payload. Validation reports
the first failing check in a fixed order; a violating manifest is shown as malformed attachments,
never partially. A blob whose id is missing from the message's cleartext ``blob_ids`` is reported
not granted, not refused.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from rine._files.entries import BLOB_ALG, AttachmentKind
from rine._files.format import cipher_size_for
from rine._files.names import has_lone_surrogate, media_type_problem, name_problem, strict_utf8
from rine._files.refusal import ManifestRefusal
from rine._utils import decode_base64url_32, is_count

if TYPE_CHECKING:
    from collections.abc import Collection

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@dataclass(frozen=True)
class EntryStatus:
    """One valid entry; ``granted`` is set for a blob and says whether ``blob_ids`` names it.

    It stays ``None`` for a blob when the message came without a ``blob_ids`` list.
    """

    index: int
    kind: AttachmentKind
    granted: bool | None = None


@dataclass(frozen=True)
class ManifestOk:
    """Every entry passed."""

    entries: tuple[EntryStatus, ...]


@dataclass(frozen=True)
class ManifestRefused:
    """The first failing check; ``index`` is set when one entry is at fault."""

    reason: ManifestRefusal
    index: int | None = None


ManifestVerdict = ManifestOk | ManifestRefused


def _is_b64u_32(value: object) -> bool:
    return decode_base64url_32(value) is not None


def _is_uuid(value: object) -> bool:
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def _is_replaces(value: object) -> bool:
    return (
        isinstance(value, dict)
        and _is_uuid(value.get("message_id"))
        and is_count(value.get("index"))
    )


def _common_problem(entry: dict[str, Any]) -> ManifestRefusal | None:
    if name_problem(entry.get("name")):
        return ManifestRefusal.BAD_NAME
    if media_type_problem(entry.get("media_type")):
        return ManifestRefusal.BAD_MEDIA_TYPE
    if not is_count(entry.get("size")):
        return ManifestRefusal.BAD_SIZE
    if not _is_b64u_32(entry.get("sha256_plain")):
        return ManifestRefusal.BAD_SHA256_PLAIN
    if "replaces" in entry and not _is_replaces(entry["replaces"]):
        return ManifestRefusal.BAD_REPLACES
    return None


def _inline_problem(entry: dict[str, Any]) -> ManifestRefusal | None:
    text = entry.get("text")
    if not isinstance(text, str):
        return ManifestRefusal.INLINE_TEXT_MISSING
    if has_lone_surrogate(text):
        return ManifestRefusal.FORBIDDEN_CHARACTER
    raw = strict_utf8(text)
    if len(raw) != entry["size"]:
        return ManifestRefusal.INLINE_SIZE_MISMATCH
    expected = decode_base64url_32(entry["sha256_plain"])
    if expected is None or not hmac.compare_digest(hashlib.sha256(raw).digest(), expected):
        return ManifestRefusal.INLINE_HASH_MISMATCH
    return None


def _blob_problem(entry: dict[str, Any]) -> ManifestRefusal | None:
    if "text" in entry:
        return ManifestRefusal.BLOB_HAS_TEXT
    if entry.get("alg") != BLOB_ALG:
        return ManifestRefusal.BAD_ALG
    if not _is_uuid(entry.get("blob_id")):
        return ManifestRefusal.BAD_BLOB_ID
    if not _is_b64u_32(entry.get("key")):
        return ManifestRefusal.BAD_KEY
    if not _is_b64u_32(entry.get("key_commit")):
        return ManifestRefusal.BAD_KEY_COMMIT
    if not _is_b64u_32(entry.get("sha256_cipher")):
        return ManifestRefusal.BAD_SHA256_CIPHER
    cipher_size = entry.get("cipher_size")
    if type(cipher_size) is not int or cipher_size != cipher_size_for(entry["size"]):
        return ManifestRefusal.CIPHER_SIZE_INCONSISTENT
    return None


def _entry_problem(entry: object) -> ManifestRefusal | None:
    if not isinstance(entry, dict):
        return ManifestRefusal.NOT_OBJECT
    kind = entry.get("kind")
    if kind not in (AttachmentKind.INLINE, AttachmentKind.BLOB):
        return ManifestRefusal.BAD_KIND
    problem = _common_problem(entry)
    if problem:
        return problem
    return _inline_problem(entry) if kind == AttachmentKind.INLINE else _blob_problem(entry)


def _granted(entry: dict[str, Any], blob_ids: Collection[str] | None) -> bool | None:
    """Whether ``blob_ids`` names a blob entry; ``None`` for an inline entry or an unknown list."""
    if entry["kind"] != AttachmentKind.BLOB or blob_ids is None:
        return None
    return entry["blob_id"] in blob_ids


def validate_manifest(
    entries: object, *, limit: int, blob_ids: Collection[str] | None
) -> ManifestVerdict:
    """Validate a received ``attachments`` value against the tier's ``limit`` per message.

    ``blob_ids`` is the message's own list of blobs, or ``None`` when it came without one (a
    streamed frame): every blob entry is then neither granted nor refused.

    Checks run in the order: count, limit, then per entry (in order) shape, ``kind``, name, media
    type, size, plaintext hash, ``replaces``, then the kind's own fields. Unknown keys are ignored.
    """
    if not isinstance(entries, list) or not entries:
        return ManifestRefused(ManifestRefusal.BAD_COUNT)
    if len(entries) > limit:
        return ManifestRefused(ManifestRefusal.TOO_MANY_ATTACHMENTS)
    for index, entry in enumerate(entries):
        problem = _entry_problem(entry)
        if problem:
            return ManifestRefused(problem, index)
    return ManifestOk(
        tuple(
            EntryStatus(
                index,
                AttachmentKind(entry["kind"]),
                _granted(entry, blob_ids),
            )
            for index, entry in enumerate(entries)
        )
    )
