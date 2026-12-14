"""``enc_meta``: a version's path, name and size, sealed under the epoch's meta key.

The server never sees them. The sealed bytes are ``nonce(12) || AES-256-GCM(meta_key, nonce,
meta_json, version AAD)``, so a sealed meta opens only in the slot (space, path tag, ``n``,
epoch) it was made for.
"""

from __future__ import annotations

from dataclasses import dataclass

from rine._files.names import media_type_problem, name_problem, note_problem
from rine._spaces._aead import gcm_open, gcm_seal
from rine._spaces._wire import sha256, version_aad
from rine._spaces.errors import NoteRefusal, SpaceMetaMismatchError, SpaceNoteError
from rine._utils import compact_json, decode_base64url_32, is_count, loads_exact, to_base64url
from rine.errors import CryptoError

#: The most ciphertext bytes an ``enc_meta`` may hold.
ENC_META_MAX_BYTES = 2048


@dataclass(frozen=True, slots=True)
class FileMeta:
    """The metadata of a version that holds a file."""

    path: str
    name: str
    media_type: str
    size: int
    sha256_plain: bytes
    note: str | None = None


@dataclass(frozen=True, slots=True)
class Tombstone:
    """The metadata of a delete: the path stays, the file does not."""

    path: str
    note: str | None = None


SpaceMeta = FileMeta | Tombstone


def check_note(note: object) -> None:
    """Refuse a note that is not a string, holds a refused character or passes 280 code points.

    The character check runs before the length is counted, so the two stacks never disagree
    about what a lone surrogate counts for.

    Raises:
        SpaceNoteError: The note is refused.
    """
    problem = note_problem(note)
    if problem:
        raise SpaceNoteError(NoteRefusal(problem.value))


def _meta_json(meta: SpaceMeta) -> bytes:
    if isinstance(meta, Tombstone):
        body: dict[str, object] = {"path": meta.path, "deleted": True}
    else:
        body = {
            "path": meta.path,
            "name": meta.name,
            "media_type": meta.media_type,
            "size": meta.size,
            "sha256_plain": to_base64url(meta.sha256_plain),
        }
    if meta.note is not None:
        check_note(meta.note)
        body["note"] = meta.note
    return compact_json(body)


def seal_meta(
    meta_key: bytes,
    meta: SpaceMeta,
    space_id: str,
    path_tag: str,
    n: int,
    key_epoch: int,
    *,
    nonce: bytes | None = None,
) -> bytes:
    """Seal ``meta`` into an ``enc_meta`` for the slot ``(space_id, path_tag, n, key_epoch)``.

    ``nonce`` is random unless a test fixes it.

    Raises:
        SpaceNoteError: The note is refused.
        CryptoError: The sealed meta would be over :data:`ENC_META_MAX_BYTES`.
    """
    sealed = gcm_seal(
        meta_key, _meta_json(meta), version_aad(space_id, path_tag, n, key_epoch), nonce
    )
    if len(sealed) > ENC_META_MAX_BYTES:
        raise CryptoError(f"enc_meta is {len(sealed)} bytes, over the {ENC_META_MAX_BYTES} limit")
    return sealed


def enc_meta_digest(enc_meta: bytes) -> bytes:
    """``SHA-256(enc_meta)``, which a signature covers and a tombstone-state row keeps."""
    return sha256(enc_meta)


def _parse(plain: bytes) -> SpaceMeta:
    """The meta a version holds, read strictly: a stricter reading is the rule where two exist."""
    body = loads_exact(plain)
    path = body["path"]
    note = body.get("note")
    if not isinstance(path, str) or ("note" in body and note_problem(note)):
        raise ValueError("path or note")
    if body.get("deleted") is True:
        return Tombstone(path=path, note=note)
    name, media_type, size = body["name"], body["media_type"], body["size"]
    digest = decode_base64url_32(body["sha256_plain"])
    bad_file = name_problem(name) or media_type_problem(media_type) or not is_count(size)
    if bad_file or digest is None:
        raise ValueError("name, media_type, size or sha256_plain")
    return FileMeta(
        path=path, name=name, media_type=media_type, size=size, sha256_plain=digest, note=note
    )


def open_meta(
    meta_key: bytes, enc_meta: bytes, space_id: str, path_tag: str, n: int, key_epoch: int
) -> SpaceMeta:
    """The metadata sealed in ``enc_meta`` for this slot.

    Raises:
        SpaceMetaMismatchError: It does not open under this key and slot, or is not valid meta.
    """
    plain = gcm_open(meta_key, enc_meta, version_aad(space_id, path_tag, n, key_epoch))
    if plain is None:
        raise SpaceMetaMismatchError
    try:
        return _parse(plain)
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        raise SpaceMetaMismatchError from error
